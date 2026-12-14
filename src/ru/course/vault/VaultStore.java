package ru.course.vault;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/** Хранит зашифрованные файлы аккаунтов и сериализует изменения на диске. */
final class VaultStore implements AutoCloseable {
    static final int PASSWORD_LIMIT = 1024;
    static final int TITLE_LIMIT = 120;
    private static final int ENTRY_LIMIT = 1000;
    private static final int FILE_LIMIT = 16 * 1024 * 1024;
    private static final int MAGIC = 0x50564c54; // PVLT
    private static final int VERSION = 1;
    private static final int HEADER_SIZE = 8 + Crypto.SALT_SIZE + Crypto.NONCE_SIZE;
    private static final String AUTH_ERROR = "Вход невозможен. Проверьте логин и пароль.";

    private final Path directory;
    private final FileChannel lockChannel;
    private final FileLock lock;
    private Session activeSession;

    /** Создаёт каталог и получает эксклюзивную блокировку для приложения. */
    VaultStore(Path directory) throws IOException {
        this.directory = directory;
        Files.createDirectories(directory);
        lockChannel = FileChannel.open(directory.resolve(".vault.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            lock = lockChannel.tryLock();
            if (lock == null) throw new VaultException("Хранилище уже открыто в другом окне приложения.");
        } catch (OverlappingFileLockException e) {
            lockChannel.close();
            throw new VaultException("Хранилище уже открыто в другом окне приложения.", e);
        } catch (IOException | RuntimeException e) {
            lockChannel.close();
            throw e;
        }
    }

    /** Проверяет учётные данные, создаёт пустое хранилище и открывает сессию. */
    synchronized Session register(String login, char[] password) throws IOException, GeneralSecurityException {
        requireOpen();
        String displayName = login.strip();
        if (displayName.length() < 3 || displayName.length() > 64
                || displayName.chars().anyMatch(Character::isISOControl)) {
            throw new VaultException("Логин должен содержать от 3 до 64 символов без управляющих знаков.");
        }
        if (password.length < 12 || password.length > PASSWORD_LIMIT) {
            throw new VaultException("Пароль должен содержать от 12 до 1024 символов.");
        }
        byte[] id = accountId(displayName);
        if (Files.exists(file(id))) {
            throw new VaultException("Этот логин уже зарегистрирован.");
        }
        Session session = openSession(displayName, id, Crypto.random(Crypto.SALT_SIZE), password);
        try {
            write(session, List.of());
            return activate(session);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            session.close();
            throw e;
        }
    }

    /** Находит файл аккаунта и возвращает сессию после проверки тега AES-GCM. */
    synchronized Session signIn(String login, char[] password) throws IOException, GeneralSecurityException {
        requireOpen();
        String displayName = login.strip();
        if (displayName.length() < 3 || displayName.length() > 64
                || password.length == 0 || password.length > PASSWORD_LIMIT) {
            throw new VaultException(AUTH_ERROR);
        }
        byte[] id = accountId(displayName);
        return activate(unlock(displayName, id, readAccount(id), password));
    }

    /** Закрывает прежнюю сессию только после успешного открытия новой. */
    private Session activate(Session session) {
        if (activeSession != null) activeSession.close();
        activeSession = session;
        return session;
    }

    /** Читает файл аккаунта в пределах допустимого размера. */
    private byte[] readAccount(byte[] id) throws IOException {
        try (var input = Files.newInputStream(file(id))) {
            return input.readNBytes(FILE_LIMIT + 1);
        } catch (NoSuchFileException e) {
            throw new VaultException(AUTH_ERROR);
        }
    }

    /** Разбирает заголовок и загружает записи при успешной расшифровке. */
    private Session unlock(String displayName, byte[] id, byte[] file, char[] password)
            throws IOException, GeneralSecurityException {
        if (file.length < HEADER_SIZE + 16 || file.length > FILE_LIMIT) throw damaged();
        byte[] header = Arrays.copyOf(file, HEADER_SIZE);
        ByteBuffer fields = ByteBuffer.wrap(header);
        if (fields.getInt() != MAGIC || fields.getInt() != VERSION) throw damaged();
        byte[] salt = new byte[Crypto.SALT_SIZE];
        byte[] nonce = new byte[Crypto.NONCE_SIZE];
        fields.get(salt).get(nonce);
        Session session = openSession(displayName, id, salt, password);
        try {
            decryptEntries(session, file, nonce, header);
            return session;
        } catch (AEADBadTagException e) {
            session.close();
            throw new VaultException("Вход невозможен. Пароль неверен или файл хранилища изменён.");
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            session.close();
            throw e;
        }
    }

    /** Проверяет метку AES-GCM до чтения записей и очищает временные данные. */
    private static void decryptEntries(Session session, byte[] file, byte[] nonce, byte[] header)
            throws GeneralSecurityException, IOException {
        Cipher cipher = Crypto.vaultCipher(Cipher.DECRYPT_MODE, session.vaultKey, nonce, header, session.id);
        byte[] plaintext = cipher.doFinal(file, HEADER_SIZE, file.length - HEADER_SIZE);
        try {
            readEntries(session, plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /** Выводит разные ключи для хранилища и полей, шифруемых сетью Фейстеля. */
    private Session openSession(String login, byte[] id, byte[] salt, char[] password)
            throws GeneralSecurityException {
        byte[] root = Crypto.derive(password, salt);
        try {
            return new Session(login, id, salt, Crypto.subkey(root, "vault-aes-v1"),
                    Crypto.subkey(root, "field-feistel-v1"));
        } finally {
            Arrays.fill(root, (byte) 0);
        }
    }

    /** Создаёт или обновляет запись после проверки названия, значений и режимов. */
    synchronized void upsert(Session session, int index, String title, Mode loginMode, char[] login,
                             Mode passwordMode, char[] password) throws IOException, GeneralSecurityException {
        requireActive(session);
        if (title.isBlank() || title.length() > TITLE_LIMIT) {
            throw new VaultException("Введите название длиной до 120 символов.");
        }
        Entry previous = index == -1 ? null : session.entryAt(index);
        if (previous == null && session.entries.size() >= ENTRY_LIMIT) {
            throw new VaultException("Достигнут предел в 1000 записей.");
        }
        validateValue("Логин", login, loginMode, previous == null ? null : previous.login());
        validateValue("Пароль", password, passwordMode, previous == null ? null : previous.password());
        saveEntry(session, index, title.strip(), previous, loginMode, login, passwordMode, password);
    }

    /** Преобразует новые значения и заменяет состояние сессии после записи файла. */
    private void saveEntry(Session session, int index, String title, Entry previous, Mode loginMode, char[] login,
                           Mode passwordMode, char[] password) throws IOException, GeneralSecurityException {
        StoredValue newLogin = null;
        StoredValue newPassword = null;
        try {
            newLogin = login.length == 0 ? previous.login() : StoredValue.create(loginMode, login, session.feistelKey);
            newPassword = password.length == 0 ? previous.password()
                    : StoredValue.create(passwordMode, password, session.feistelKey);
            commitEntry(session, index, new Entry(title, newLogin, newPassword));
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            if (newLogin != null && login.length != 0) newLogin.clear();
            if (newPassword != null && password.length != 0) newPassword.clear();
            throw e;
        }
        if (previous != null) {
            if (previous.login() != newLogin) previous.login().clear();
            if (previous.password() != newPassword) previous.password().clear();
        }
    }

    /** Собирает список для записи, сохраняя исходный до завершения операции. */
    private void commitEntry(Session session, int index, Entry replacement)
            throws IOException, GeneralSecurityException {
        List<Entry> next = new ArrayList<>(session.entries);
        if (index == -1) {
            next.add(replacement);
        } else {
            next.set(index, replacement);
        }
        commit(session, next);
    }

    /** Проверяет наличие нового значения, если поле добавляется или меняет режим. */
    private static void validateValue(String field, char[] value, Mode mode, StoredValue previous) throws IOException {
        if (value.length > PASSWORD_LIMIT) {
            throw new VaultException("В поле «" + field + "» допускается до 1024 символов.");
        }
        if (value.length == 0 && (previous == null || previous.mode() != mode)) {
            throw new VaultException("Заполните поле «" + field + "».");
        }
    }

    /** Удаляет запись из файла и очищает её значения после успешной записи. */
    synchronized void remove(Session session, int index) throws IOException, GeneralSecurityException {
        requireActive(session);
        Entry removed = session.entryAt(index);
        List<Entry> next = new ArrayList<>(session.entries);
        next.remove(index);
        commit(session, next);
        removed.clear();
    }

    /** Обновляет список в памяти только после успешной замены файла. */
    private void commit(Session session, List<Entry> next) throws IOException, GeneralSecurityException {
        write(session, next);
        session.entries = Collections.unmodifiableList(next);
    }

    /** Шифрует сериализованные записи и сохраняет файл с новым nonce. */
    private void write(Session session, List<Entry> entries) throws IOException, GeneralSecurityException {
        byte[] nonce = Crypto.random(Crypto.NONCE_SIZE);
        byte[] header = ByteBuffer.allocate(HEADER_SIZE).putInt(MAGIC).putInt(VERSION)
                .put(session.salt).put(nonce).array();
        byte[] ciphertext = encryptEntries(session, entries, nonce, header);
        replaceFile(session, header, ciphertext);
    }

    /** Сериализует записи и очищает буферы открытых данных после шифрования. */
    private static byte[] encryptEntries(Session session, List<Entry> entries, byte[] nonce, byte[] header)
            throws IOException, GeneralSecurityException {
        try (var buffer = new WipingBuffer(); var output = new DataOutputStream(buffer)) {
            output.writeInt(entries.size());
            for (Entry entry : entries) {
                output.writeUTF(entry.title());
                writeValue(output, entry.login());
                writeValue(output, entry.password());
            }
            Cipher cipher = Crypto.vaultCipher(Cipher.ENCRYPT_MODE, session.vaultKey, nonce, header, session.id);
            return buffer.encrypt(cipher);
        }
    }

    /** Сохраняет зашифрованные данные во временный файл и атомарно заменяет прежний. */
    private void replaceFile(Session session, byte[] header, byte[] ciphertext) throws IOException {
        Path temporary = Files.createTempFile(directory, "vault-", ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                writeAll(channel, header);
                writeAll(channel, ciphertext);
                channel.force(true);
            }
            Files.move(temporary, file(session.id),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Записывает все байты, включая случай частичной записи в канал. */
    private static void writeAll(FileChannel channel, byte[] bytes) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        while (buffer.hasRemaining()) channel.write(buffer);
    }

    /** Записывает имя режима, длину и содержимое поля. */
    private static void writeValue(DataOutputStream output, StoredValue value) throws IOException {
        output.writeUTF(value.mode().name());
        output.writeInt(value.data().length);
        output.write(value.data());
    }

    /** Загружает записи из аутентифицированного буфера с проверкой границ. */
    private static void readEntries(Session session, byte[] plaintext) throws IOException {
        try (var input = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            int count = input.readInt();
            if (count < 0 || count > ENTRY_LIMIT) throw damaged();
            List<Entry> entries = new ArrayList<>(count);
            session.entries = Collections.unmodifiableList(entries);
            for (int i = 0; i < count; i++) {
                String title = input.readUTF();
                if (title.isBlank() || title.length() > TITLE_LIMIT) throw damaged();
                entries.add(new Entry(title, readValue(input), readValue(input)));
            }
            if (input.read() != -1) throw damaged();
        } catch (IllegalArgumentException e) {
            throw damaged();
        }
    }

    /** Восстанавливает одно поле из входного потока и проверяет его длину. */
    private static StoredValue readValue(DataInputStream input) throws IOException {
        Mode mode = Mode.valueOf(input.readUTF());
        int length = input.readInt();
        if (length <= 0 || length > PASSWORD_LIMIT * 4 + 32) throw damaged();
        if (mode == Mode.MD5 && length != 16) throw damaged();
        if (mode == Mode.SALTED && length != Crypto.SALT_SIZE + 32) throw damaged();
        byte[] bytes = input.readNBytes(length);
        if (bytes.length != length) throw damaged();
        return new StoredValue(mode, bytes);
    }

    /** Строит имя файла по идентификатору аккаунта. */
    private Path file(byte[] id) { return directory.resolve(HexFormat.of().formatHex(id) + ".vault"); }

    /** Вычисляет постоянный идентификатор логина без учёта регистра. */
    private static byte[] accountId(String login) throws GeneralSecurityException {
        return Crypto.digest("SHA-256", login.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8));
    }

    /** Формирует сообщение о повреждённом или неизвестном формате. */
    private static IOException damaged() {
        return new VaultException("Файл хранилища повреждён или имеет неподдерживаемый формат.");
    }

    /** После освобождения блокировки каталог может использовать другой процесс. */
    private void requireOpen() {
        if (!lock.isValid()) throw new IllegalStateException("Хранилище закрыто.");
    }

    /** Принимает изменения только от последней активной сессии этого хранилища. */
    private void requireActive(Session session) {
        requireOpen();
        if (session == null || session != activeSession || session.closed) {
            throw new IllegalStateException("Сессия недействительна.");
        }
    }

    /** Закрывает сессию перед освобождением блокировки каталога. */
    @Override
    public synchronized void close() throws IOException {
        if (activeSession != null) activeSession.close();
        activeSession = null;
        lockChannel.close();
    }

    /** Очищает внутренний байтовый буфер при закрытии. */
    private static final class WipingBuffer extends ByteArrayOutputStream {
        /** Передаёт в шифр только заполненную часть массива. */
        byte[] encrypt(Cipher cipher) throws GeneralSecurityException {
            return cipher.doFinal(buf, 0, count);
        }

        /** Обнуляет выделенный массив. */
        @Override
        public void close() { Arrays.fill(buf, (byte) 0); }
    }

    /** Удерживает ключи и список записей одного открытого аккаунта. */
    final class Session implements AutoCloseable {
        final String login;
        private final byte[] id;
        private final byte[] salt;
        private final byte[] vaultKey;
        private final byte[] feistelKey;
        private List<Entry> entries = List.of();
        private boolean closed;

        /** Принимает вычисленные ключи аккаунта и создаёт пустой список записей. */
        private Session(String login, byte[] id, byte[] salt, byte[] vaultKey, byte[] feistelKey) {
            this.login = login;
            this.id = id;
            this.salt = salt;
            this.vaultKey = vaultKey;
            this.feistelKey = feistelKey;
        }

        /** Возвращает неизменяемый снимок списка. */
        List<Entry> entries() { return entries; }

        /** Отклоняет изменение или удаление записи с устаревшим индексом. */
        private Entry entryAt(int index) throws VaultException {
            if (index < 0 || index >= entries.size()) {
                throw new VaultException("Запись не найдена. Выберите её в списке заново.");
            }
            return entries.get(index);
        }

        /** Ищет по названию. Пароли и логины при поиске остаются в формате хранения. */
        List<Entry> search(String query) {
            String term = query.strip().toLowerCase(Locale.ROOT);
            if (term.isEmpty()) return entries;
            return entries.stream()
                    .filter(entry -> entry.title().toLowerCase(Locale.ROOT).contains(term))
                    .toList();
        }

        /** Раскрывает обратимое поле, используя ключ этой сессии. */
        String reveal(StoredValue value) throws GeneralSecurityException {
            if (closed) throw new IllegalStateException("Хранилище закрыто.");
            return value.reveal(feistelKey);
        }

        /** Обнуляет массивы ключей и значений и освобождает список. */
        @Override
        public void close() {
            synchronized (VaultStore.this) {
                if (closed) return;
                closed = true;
                if (activeSession == this) activeSession = null;
                Arrays.fill(vaultKey, (byte) 0);
                Arrays.fill(feistelKey, (byte) 0);
                entries.forEach(Entry::clear);
                entries = List.of();
            }
        }
    }
}
