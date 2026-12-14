package ru.course.vault;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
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
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/** Хранилище аккаунтов в одном каталоге. Для каждого логина создаётся отдельный файл. */
final class VaultStore implements AutoCloseable {
    static final int PASSWORD_LIMIT = 1024;
    static final int TITLE_LIMIT = 120;
    static final int ENTRY_LIMIT = 1000;
    private static final int FILE_LIMIT = 16 * 1024 * 1024;
    private static final int MAGIC = 0x50564c54; // PVLT
    private static final int VERSION = 1;
    private static final int HEADER_SIZE = 8 + Crypto.SALT_SIZE + Crypto.NONCE_SIZE;
    private static final String AUTH_ERROR = "Вход невозможен. Проверьте логин и пароль.";
    private static final String ALREADY_OPEN = "Хранилище уже открыто в другом окне приложения.";

    private final Path directory;
    private final FileChannel lockChannel;
    private final FileLock lock;
    private Session activeSession;

    /** Блокирует каталог до вызова {@link #close()}, чтобы два окна не перезаписали изменения друг друга. */
    VaultStore(Path directory) throws IOException {
        this.directory = directory;
        Files.createDirectories(directory);
        lockChannel = FileChannel.open(directory.resolve(".vault.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            lock = lockChannel.tryLock();
            if (lock == null) {
                throw new VaultException(ALREADY_OPEN);
            }
        } catch (IOException | RuntimeException e) {
            lockChannel.close();
            if (e instanceof OverlappingFileLockException) {
                throw new VaultException(ALREADY_OPEN, e);
            }
            throw e;
        }
    }

    /** Регистрирует пользователя и сразу открывает его пустое хранилище. Занятый логин отклоняется. */
    synchronized Session register(String login, char[] password) throws IOException, GeneralSecurityException {
        requireOpen();
        String displayName = login.strip();
        if (!validLogin(displayName)) {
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

    /** Открывает файл по логину. Если пароль не подошёл, текущая сессия остаётся активной. */
    synchronized Session signIn(String login, char[] password) throws IOException, GeneralSecurityException {
        requireOpen();
        String displayName = login.strip();
        if (!validLogin(displayName) || password.length == 0 || password.length > PASSWORD_LIMIT) {
            throw new VaultException(AUTH_ERROR);
        }
        byte[] id = accountId(displayName);
        return activate(unlock(displayName, id, readAccount(id), password));
    }

    /** Для входа и регистрации действуют одни правила. Пробелы по краям уже убраны. */
    private static boolean validLogin(String login) {
        return login.length() >= 3 && login.length() <= 64
                && login.chars().noneMatch(Character::isISOControl);
    }

    /** Закрывает прежнюю сессию только после успешного открытия новой. */
    private Session activate(Session session) {
        if (activeSession != null) activeSession.close();
        activeSession = session;
        return session;
    }

    /** Дополнительный байт позволяет обнаружить превышение лимита без чтения всего файла. */
    private byte[] readAccount(byte[] id) throws IOException {
        try (var input = Files.newInputStream(file(id))) {
            return input.readNBytes(FILE_LIMIT + 1);
        } catch (NoSuchFileException e) {
            throw new VaultException(AUTH_ERROR);
        }
    }

    /** Извлекает соль и nonce из заголовка. Если расшифровка не удалась, стирает ключи новой сессии. */
    private Session unlock(String displayName, byte[] id, byte[] file, char[] password)
            throws IOException, GeneralSecurityException {
        if (file.length < HEADER_SIZE + 16 || file.length > FILE_LIMIT) throw VaultException.damagedFile();
        byte[] header = Arrays.copyOf(file, HEADER_SIZE);
        ByteBuffer fields = ByteBuffer.wrap(header);
        if (fields.getInt() != MAGIC || fields.getInt() != VERSION) throw VaultException.damagedFile();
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

    /** Передаёт список в {@link EntryCodec} только после проверки тега AES-GCM. */
    private static void decryptEntries(Session session, byte[] file, byte[] nonce, byte[] header)
            throws GeneralSecurityException, IOException {
        Cipher cipher = Crypto.vaultCipher(Cipher.DECRYPT_MODE, session.vaultKey, nonce, header, session.id);
        byte[] plaintext = cipher.doFinal(file, HEADER_SIZE, file.length - HEADER_SIZE);
        try {
            session.entries = EntryCodec.readEntries(plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /** Из одного пароля получает два ключа. Один нужен для файла, второй — для полей в режиме Фейстеля. */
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

    /**
     * Сохраняет запись и возвращает её для выделения в таблице.
     * Индекс {@code -1} означает добавление. При правке поле можно оставить пустым, если режим не менялся.
     */
    synchronized Entry upsert(Session session, int index, String title, Mode loginMode, char[] login,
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
        return saveEntry(session, index, title.strip(), previous, loginMode, login, passwordMode, password);
    }

    /** После сохранения стирает только заменённые поля. При ошибке очищает новые данные и оставляет старые. */
    private Entry saveEntry(Session session, int index, String title, Entry previous, Mode loginMode, char[] login,
                            Mode passwordMode, char[] password) throws IOException, GeneralSecurityException {
        Entry replacement;
        StoredValue newLogin = null;
        StoredValue newPassword = null;
        try {
            newLogin = login.length == 0 ? previous.login() : StoredValue.create(loginMode, login, session.feistelKey);
            newPassword = password.length == 0 ? previous.password()
                    : StoredValue.create(passwordMode, password, session.feistelKey);
            replacement = new Entry(title, newLogin, newPassword);
            commitEntry(session, index, replacement);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            if (newLogin != null && login.length != 0) newLogin.clear();
            if (newPassword != null && password.length != 0) newPassword.clear();
            throw e;
        }
        if (previous != null) {
            if (previous.login() != newLogin) previous.login().clear();
            if (previous.password() != newPassword) previous.password().clear();
        }
        return replacement;
    }

    /** Вносит правку в копию списка. При ошибке записи на диск в окне останутся прежние данные. */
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

    /** При смене режима нужно заново ввести значение, ведь в старом поле может храниться только хеш. */
    private static void validateValue(String field, char[] value, Mode mode, StoredValue previous) throws IOException {
        if (value.length > PASSWORD_LIMIT) {
            throw new VaultException("В поле «" + field + "» допускается до 1024 символов.");
        }
        if (value.length == 0 && (previous == null || previous.mode() != mode)) {
            throw new VaultException("Заполните поле «" + field + "».");
        }
    }

    /** Сначала сохраняет список без удалённой записи, затем стирает её логин и пароль из памяти. */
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
        session.entries = List.copyOf(next);
    }

    /** Для каждого сохранения выбирает новый nonce и записывает его в заголовок рядом с солью. */
    private void write(Session session, List<Entry> entries) throws IOException, GeneralSecurityException {
        byte[] nonce = Crypto.random(Crypto.NONCE_SIZE);
        byte[] header = ByteBuffer.allocate(HEADER_SIZE).putInt(MAGIC).putInt(VERSION)
                .put(session.salt).put(nonce).array();
        Cipher cipher = Crypto.vaultCipher(Cipher.ENCRYPT_MODE, session.vaultKey, nonce, header, session.id);
        byte[] ciphertext = EntryCodec.encryptEntries(entries, cipher);
        replaceFile(session, header, ciphertext);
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

    /** Повторяет запись, если канал принял только часть буфера. */
    private static void writeAll(FileChannel channel, byte[] bytes) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        while (buffer.hasRemaining()) channel.write(buffer);
    }

    /** Имя файла состоит из шестнадцатеричной записи идентификатора и расширения {@code .vault}. */
    private Path file(byte[] id) {
        return directory.resolve(HexFormat.of().formatHex(id) + ".vault");
    }

    /** Приводит логин к нижнему регистру перед хешированием, чтобы {@code Demo} и {@code demo} открывали один файл. */
    private static byte[] accountId(String login) throws GeneralSecurityException {
        return Crypto.digest("SHA-256", login.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8));
    }

    /** Отклоняет обращения к хранилищу после снятия блокировки каталога. */
    private void requireOpen() {
        if (!lock.isValid()) throw new IllegalStateException("Хранилище закрыто.");
    }

    /** Запрещает менять записи из закрытой сессии или сессии другого хранилища. */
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
        lockChannel.close();
    }

    /** Ключи и записи пользователя на время работы с аккаунтом. */
    final class Session implements AutoCloseable {
        final String login;
        private final byte[] id;
        private final byte[] salt;
        private final byte[] vaultKey;
        private final byte[] feistelKey;
        private List<Entry> entries = List.of();
        private boolean closed;

        /** Принимает ключи аккаунта. При входе список появится после проверки файла. */
        private Session(String login, byte[] id, byte[] salt, byte[] vaultKey, byte[] feistelKey) {
            this.login = login;
            this.id = id;
            this.salt = salt;
            this.vaultKey = vaultKey;
            this.feistelKey = feistelKey;
        }

        /** Полный список записей до фильтрации. Изменять его напрямую нельзя. */
        List<Entry> entries() {
            return entries;
        }

        /** Находит запись по индексу в полном списке, даже если в таблице действует фильтр. */
        private Entry entryAt(int index) throws VaultException {
            if (index < 0 || index >= entries.size()) {
                throw new VaultException("Запись не найдена. Выберите её в списке заново.");
            }
            return entries.get(index);
        }

        /** Ищет часть названия без учёта регистра. Пустой запрос возвращает все записи в исходном порядке. */
        List<Entry> search(String query) {
            String term = query.strip().toLowerCase(Locale.ROOT);
            if (term.isEmpty()) return entries;
            return entries.stream()
                    .filter(entry -> entry.title().toLowerCase(Locale.ROOT).contains(term))
                    .toList();
        }

        /** Показывает текст обратимого поля, пока сессия открыта. */
        String reveal(StoredValue value) throws GeneralSecurityException {
            if (closed) throw new IllegalStateException("Хранилище закрыто.");
            return value.reveal(feistelKey);
        }

        /** Стирает ключи, логины и пароли записей. Повторный вызов безопасен. */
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
