package ru.course.vault;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/** Режим хранения поля и его содержимое до шифрования всего списка. */
record StoredValue(Mode mode, byte[] data) {
    /** Обнуляет байты поля после замены записи или выхода из аккаунта. */
    void clear() {
        Arrays.fill(data, (byte) 0);
    }

    /** Преобразует поле для записи в файл. PBKDF2 принимает символы, остальные режимы работают с байтами UTF-8. */
    static StoredValue create(Mode mode, char[] value, byte[] feistelKey) throws GeneralSecurityException {
        byte[] bytes = mode == Mode.SALTED ? null : utf8(value);
        try {
            return new StoredValue(mode, switch (mode) {
                case PLAIN -> bytes;
                case BASE64 -> Base64.getEncoder().encode(bytes);
                case MD5 -> Crypto.digest("MD5", bytes);
                case FEISTEL -> Feistel.encrypt(bytes, feistelKey);
                case SALTED -> saltedHash(value, Crypto.random(Crypto.SALT_SIZE));
            });
        } finally {
            if (bytes != null && mode != Mode.PLAIN) {
                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    /** В формате v1 соль занимает первые 16 байт, за ней записан результат PBKDF2. */
    private static byte[] saltedHash(char[] value, byte[] salt) throws GeneralSecurityException {
        byte[] hash = Crypto.derive(value, salt);
        try {
            return ByteBuffer.allocate(salt.length + hash.length).put(salt).put(hash).array();
        } finally {
            Arrays.fill(hash, (byte) 0);
        }
    }

    /** Восстанавливает текст поля. Для MD5 и PBKDF2 доступна только проверка через {@link #matches}. */
    String reveal(byte[] feistelKey) throws GeneralSecurityException {
        byte[] bytes = switch (mode) {
            case PLAIN -> data.clone();
            case BASE64 -> Base64.getDecoder().decode(data);
            case FEISTEL -> Feistel.decrypt(data, feistelKey);
            case MD5, SALTED -> throw new IllegalStateException("Для хеша доступна проверка значения.");
        };
        try {
            return new String(bytes, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Сверяет хеш введённого текста с сохранённым. Для PBKDF2 берёт соль из самого поля. */
    boolean matches(char[] candidate) throws GeneralSecurityException {
        byte[] actual;
        if (mode == Mode.SALTED) {
            actual = saltedHash(candidate, Arrays.copyOf(data, Crypto.SALT_SIZE));
        } else if (mode == Mode.MD5) {
            byte[] bytes = utf8(candidate);
            try {
                actual = Crypto.digest("MD5", bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } else {
            throw new IllegalStateException("Проверка предназначена для хешей.");
        }
        try {
            return MessageDigest.isEqual(data, actual);
        } finally {
            Arrays.fill(actual, (byte) 0);
        }
    }

    /** Кодирует массив символов в UTF-8 и очищает промежуточный буфер. */
    private static byte[] utf8(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] result = new byte[buffer.remaining()];
        buffer.get(result);
        Arrays.fill(buffer.array(), (byte) 0);
        return result;
    }
}
