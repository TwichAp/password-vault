package ru.course.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EntryCodecTest {
    @Test
    void emptyListTakesExactlyFourBytes() throws IOException {
        assertTrue(EntryCodec.readEntries(new byte[Integer.BYTES]).isEmpty());
        assertThrows(VaultException.class, () -> EntryCodec.readEntries(new byte[Integer.BYTES + 1]));
    }

    @Test
    void rejectsTooManyEntriesBeforeReadingFields() {
        byte[] input = ByteBuffer.allocate(4).putInt(VaultStore.ENTRY_LIMIT + 1).array();
        assertThrows(VaultException.class, () -> EntryCodec.readEntries(input));
    }

    @ParameterizedTest
    @CsvSource({
            "FEISTEL,16", "FEISTEL,33", "BASE64,3", "MD5,15",
            "SALTED,47", "UNKNOWN,4", "PLAIN,0"
    })
    void rejectsInvalidPasswordAfterReadingLogin(String mode, int length) throws IOException {
        byte[] input = entryWithPassword(mode, length, new byte[length]);
        assertThrows(VaultException.class, () -> EntryCodec.readEntries(input));
    }

    @Test
    void rejectsTruncatedPassword() throws IOException {
        byte[] input = entryWithPassword("PLAIN", 8, new byte[7]);
        assertThrows(VaultException.class, () -> EntryCodec.readEntries(input));
    }

    private static byte[] entryWithPassword(String mode, int length, byte[] bytes) throws IOException {
        var buffer = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(buffer)) {
            out.writeInt(1);
            out.writeUTF("Портал");
            out.writeUTF("PLAIN");
            out.writeInt(1);
            out.writeByte('a');
            out.writeUTF(mode);
            out.writeInt(length);
            out.write(bytes);
        }
        return buffer.toByteArray();
    }
}
