package ru.course.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class StoredValueTest {
    private final byte[] key = Crypto.random(32);

    @ParameterizedTest
    @EnumSource(value = Mode.class, names = {"PLAIN", "BASE64", "FEISTEL"})
    void preservesUnicodeAndSpaces(Mode mode) throws GeneralSecurityException {
        String text = "Логин с пробелами 🔐  ";
        StoredValue stored = StoredValue.create(mode, text.toCharArray(), key);
        assertEquals(text, stored.reveal(key));
    }

    @ParameterizedTest
    @EnumSource(value = Mode.class, names = {"MD5", "SALTED"})
    void verifiesHashWithoutRevealingText(Mode mode) throws GeneralSecurityException {
        StoredValue stored = StoredValue.create(mode, "секрет🔐".toCharArray(), key);
        assertTrue(stored.matches("секрет🔐".toCharArray()));
        assertFalse(stored.matches("другой".toCharArray()));
        assertThrows(IllegalStateException.class, () -> stored.reveal(key));
    }

    @Test
    void base64AndMd5MatchKnownExamples() throws GeneralSecurityException {
        char[] input = "abc".toCharArray();
        var base64 = StoredValue.create(Mode.BASE64, input, key);
        var md5 = StoredValue.create(Mode.MD5, input, key);
        assertEquals("YWJj", new String(base64.data(), StandardCharsets.US_ASCII));
        assertEquals("900150983cd24fb0d6963f7d28e17f72", HexFormat.of().formatHex(md5.data()));
    }

    @Test
    void usesFreshSaltOrIv() throws GeneralSecurityException {
        for (Mode mode : new Mode[]{Mode.SALTED, Mode.FEISTEL}) {
            char[] text = "одно значение".toCharArray();
            var first = StoredValue.create(mode, text, key);
            var second = StoredValue.create(mode, text, key);
            assertFalse(Arrays.equals(Arrays.copyOf(first.data(), 16), Arrays.copyOf(second.data(), 16)));
        }
    }

    @Test
    void feistelRoundTripsAcrossBlockSizes() throws GeneralSecurityException {
        for (int length : new int[]{0, 1, 15, 16, 17, 32, 63, 3072}) {
            byte[] plaintext = Crypto.random(length);
            byte[] ciphertext = Feistel.encrypt(plaintext, key);
            assertArrayEquals(plaintext, Feistel.decrypt(ciphertext, key));
        }
    }

    @Test
    void feistelRejectsIvWithoutData() {
        assertThrows(GeneralSecurityException.class, () -> Feistel.decrypt(new byte[16], key));
    }
}
