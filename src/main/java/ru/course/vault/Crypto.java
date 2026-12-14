package ru.course.vault;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** Ключи для файла и отдельных полей, хеширование и настройка AES-GCM. */
final class Crypto {
    static final int SALT_SIZE = 16;
    static final int NONCE_SIZE = 12;
    private static final int ITERATIONS = 600_000;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Все методы статические. Ключи хранит открытая сессия. */
    private Crypto() {}

    /** Заполняет новый массив из {@code size} байт с помощью {@link SecureRandom}. */
    static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /** Вычисляет 256-битный ключ из пароля и соли за 600 000 итераций PBKDF2-HMAC-SHA-256. */
    static byte[] derive(char[] password, byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /** Вычисляет хеш массива байтов. SHA-256 нужен для имени файла, MD5 — для полей записи. */
    static byte[] digest(String algorithm, byte[] value) throws GeneralSecurityException {
        return MessageDigest.getInstance(algorithm).digest(value);
    }

    /** Разные метки {@code purpose} дают отдельные ключи для файла и для шифра Фейстеля. */
    static byte[] subkey(byte[] root, String purpose) throws GeneralSecurityException {
        return mac(root).doFinal(purpose.getBytes(StandardCharsets.US_ASCII));
    }

    /** Возвращает новый экземпляр HMAC-SHA-256 для работы с заданным ключом. */
    static Mac mac(byte[] key) throws GeneralSecurityException {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac;
    }

    /** Настраивает AES-GCM так, чтобы при расшифровке проверялись также заголовок и идентификатор аккаунта. */
    static Cipher vaultCipher(int mode, byte[] key, byte[] nonce, byte[] header, byte[] accountId)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(header);
        cipher.updateAAD(accountId);
        return cipher;
    }
}
