package ru.course.vault;

import javax.crypto.Cipher;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.UTFDataFormatException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Формат списка записей в файле версии 1. Заголовок файла обрабатывает {@link VaultStore}.
 * Имена констант {@link Mode} входят в формат и должны сохраняться при изменении подписей в окне.
 */
final class EntryCodec {
    /** Все операции работают с переданным буфером или шифром. */
    private EntryCodec() {}

    /** Записывает количество записей, затем для каждой записи — название, логин и пароль. */
    static byte[] encryptEntries(List<Entry> entries, Cipher cipher) throws IOException, GeneralSecurityException {
        try (var buffer = new WipingBuffer(); var output = new DataOutputStream(buffer)) {
            output.writeInt(entries.size());
            for (Entry entry : entries) {
                output.writeUTF(entry.title());
                writeValue(output, entry.login());
                writeValue(output, entry.password());
            }
            return buffer.encrypt(cipher);
        }
    }

    /** Длина поля измеряется в байтах после преобразования. */
    private static void writeValue(DataOutputStream output, StoredValue value) throws IOException {
        output.writeUTF(value.mode().name());
        output.writeInt(value.data().length);
        output.write(value.data());
    }

    /** Возвращает список только после проверки всех записей и конца буфера. */
    static List<Entry> readEntries(byte[] plaintext) throws IOException {
        List<Entry> entries = new ArrayList<>();
        try (var input = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            int count = input.readInt();
            if (count < 0 || count > VaultStore.ENTRY_LIMIT) {
                throw VaultException.damagedFile();
            }
            for (int i = 0; i < count; i++) {
                entries.add(readEntry(input));
            }
            if (input.read() != -1) {
                throw VaultException.damagedFile();
            }
            return List.copyOf(entries);
        } catch (IOException | RuntimeException e) {
            entries.forEach(Entry::clear);
            if (e instanceof EOFException || e instanceof UTFDataFormatException
                    || e instanceof IllegalArgumentException) {
                throw VaultException.damagedFile();
            }
            throw e;
        }
    }

    /** Если чтение пароля прервалось, очищает уже прочитанный логин. */
    private static Entry readEntry(DataInputStream input) throws IOException {
        String title = input.readUTF();
        if (title.isBlank() || title.length() > VaultStore.TITLE_LIMIT) {
            throw VaultException.damagedFile();
        }
        StoredValue login = readValue(input);
        try {
            return new Entry(title, login, readValue(input));
        } catch (IOException | RuntimeException e) {
            login.clear();
            throw e;
        }
    }

    /** Проверяет размер до выделения массива. Входной поток всегда читает из памяти. */
    private static StoredValue readValue(DataInputStream input) throws IOException {
        Mode mode = Mode.valueOf(input.readUTF());
        int length = input.readInt();
        if (length > input.available() || !validLength(mode, length)) {
            throw VaultException.damagedFile();
        }
        return new StoredValue(mode, input.readNBytes(length));
    }

    /** У хешей фиксированный размер, у шифра Фейстеля перед блоками записан вектор инициализации. */
    private static boolean validLength(Mode mode, int length) {
        if (length <= 0 || length > VaultStore.PASSWORD_LIMIT * 4 + 32) {
            return false;
        }
        return switch (mode) {
            case PLAIN -> true;
            case BASE64 -> length % 4 == 0;
            case MD5 -> length == 16;
            case SALTED -> length == Crypto.SALT_SIZE + 32;
            case FEISTEL -> Feistel.validLength(length);
        };
    }

    /** Позволяет зашифровать буфер без дополнительной копии открытых данных. */
    private static final class WipingBuffer extends ByteArrayOutputStream {
        /** Шифрует только заполненную часть массива. */
        byte[] encrypt(Cipher cipher) throws GeneralSecurityException {
            return cipher.doFinal(buf, 0, count);
        }

        /** Очищает массив и при ошибке шифрования. */
        @Override
        public void close() {
            Arrays.fill(buf, (byte) 0);
        }
    }
}
