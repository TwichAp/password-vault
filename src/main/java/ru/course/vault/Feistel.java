package ru.course.vault;

import javax.crypto.Mac;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Учебная сеть Фейстеля для одного поля записи. Блоки по 16 байт связаны в режиме CBC. */
final class Feistel {
    private static final int BLOCK_SIZE = 16;
    private static final int ROUNDS = 8;

    /** Ключ передаётся при каждом вызове, поэтому отдельный объект шифра не нужен. */
    private Feistel() {}

    /** Шифрует поле и помещает случайный вектор инициализации перед первым блоком. */
    static byte[] encrypt(byte[] input, byte[] key) throws GeneralSecurityException {
        Mac mac = Crypto.mac(key);
        int padding = BLOCK_SIZE - input.length % BLOCK_SIZE;
        byte[] padded = Arrays.copyOf(input, input.length + padding);
        Arrays.fill(padded, input.length, padded.length, (byte) padding);
        byte[] iv = Crypto.random(BLOCK_SIZE);
        ByteBuffer output = ByteBuffer.allocate(BLOCK_SIZE + padded.length).put(iv);
        ByteBuffer blocks = ByteBuffer.wrap(padded);
        ByteBuffer previous = ByteBuffer.wrap(iv);
        try {
            long left = previous.getLong();
            long right = previous.getLong();
            while (blocks.hasRemaining()) {
                transform(blocks.getLong() ^ left, blocks.getLong() ^ right, mac, true, output);
                left = output.getLong(output.position() - BLOCK_SIZE);
                right = output.getLong(output.position() - Long.BYTES);
            }
            return output.array();
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    /** В начале поля хранится вектор инициализации, за ним хотя бы один целый блок. */
    static boolean validLength(int length) {
        return length >= 2 * BLOCK_SIZE && length % BLOCK_SIZE == 0;
    }

    /** Читает вектор инициализации, расшифровывает блоки и убирает дополнение PKCS#7. */
    static byte[] decrypt(byte[] input, byte[] key) throws GeneralSecurityException {
        if (!validLength(input.length)) {
            throw new GeneralSecurityException("Некорректная длина шифротекста Фейстеля.");
        }
        ByteBuffer blocks = ByteBuffer.wrap(input);
        ByteBuffer output = ByteBuffer.allocate(input.length - BLOCK_SIZE);
        Mac mac = Crypto.mac(key);
        long previousLeft = blocks.getLong();
        long previousRight = blocks.getLong();
        while (blocks.hasRemaining()) {
            long left = blocks.getLong();
            long right = blocks.getLong();
            int position = output.position();
            transform(left, right, mac, false, output);
            output.putLong(position, output.getLong(position) ^ previousLeft);
            output.putLong(position + Long.BYTES, output.getLong(position + Long.BYTES) ^ previousRight);
            previousLeft = left;
            previousRight = right;
        }
        return unpad(output.array());
    }

    /** Последний байт задаёт длину дополнения PKCS#7. Проверяются все байты хвоста. */
    private static byte[] unpad(byte[] padded) throws GeneralSecurityException {
        try {
            int padding = Byte.toUnsignedInt(padded[padded.length - 1]);
            if (padding == 0 || padding > BLOCK_SIZE) {
                throw new GeneralSecurityException("Некорректное дополнение блока Фейстеля.");
            }
            for (int i = padded.length - padding; i < padded.length; i++) {
                if (padded[i] != padding) {
                    throw new GeneralSecurityException("Некорректное дополнение блока Фейстеля.");
                }
            }
            return Arrays.copyOf(padded, padded.length - padding);
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    /** За восемь раундов преобразует две половины блока. При расшифровке раунды идут в обратном порядке. */
    private static void transform(long left, long right, Mac mac, boolean encrypt, ByteBuffer out) {
        ByteBuffer input = ByteBuffer.allocate(1 + Long.BYTES);
        for (int step = 0; step < ROUNDS; step++) {
            int round = encrypt ? step : ROUNDS - 1 - step;
            long half = encrypt ? right : left;
            input.put(0, (byte) round).putLong(1, half);
            byte[] hash = mac.doFinal(input.array());
            long mixed = ByteBuffer.wrap(hash).getLong();
            Arrays.fill(hash, (byte) 0);
            if (encrypt) {
                right = left ^ mixed;
                left = half;
            } else {
                left = right ^ mixed;
                right = half;
            }
        }
        out.putLong(left).putLong(right);
        Arrays.fill(input.array(), (byte) 0);
    }
}
