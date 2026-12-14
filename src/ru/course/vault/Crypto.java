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

/** Предоставляет криптографические примитивы на основе Java Cryptography Architecture. */
final class Crypto {
    static final int SALT_SIZE = 16;
    static final int NONCE_SIZE = 12;
    private static final int ITERATIONS = 600_000;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Запрещает создание экземпляра класса утилит. */
    private Crypto() {}

    /** Возвращает заданное число байтов из криптографического генератора. */
    static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /** Формирует 256-битный результат PBKDF2-HMAC-SHA-256 с солью. */
    static byte[] derive(char[] password, byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /** Вычисляет дайджест байтов запрошенным алгоритмом JCA. */
    static byte[] digest(String algorithm, byte[] value) throws GeneralSecurityException {
        return MessageDigest.getInstance(algorithm).digest(value);
    }

    /** Выводит ключ для одной операции, включая её метку в HMAC. */
    static byte[] subkey(byte[] root, String purpose) throws GeneralSecurityException {
        return mac(root).doFinal(purpose.getBytes(StandardCharsets.US_ASCII));
    }

    /** Инициализирует HMAC-SHA-256 для заданного ключа. */
    static Mac mac(byte[] key) throws GeneralSecurityException {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac;
    }

    /** Привязывает шифротекст к заголовку файла и владельцу хранилища через AAD. */
    static Cipher vaultCipher(int mode, byte[] key, byte[] nonce, byte[] header, byte[] accountId)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(header);
        cipher.updateAAD(accountId);
        return cipher;
    }
}
