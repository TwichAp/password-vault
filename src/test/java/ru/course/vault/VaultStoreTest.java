package ru.course.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class VaultStoreTest {
    private static final String ACCOUNT = "demo";
    private static final String ACCOUNT_PASSWORD = "test account phrase";

    @TempDir Path directory;

    @Test
    void opensVersionOneVault() throws Exception {
        String name = HexFormat.of().formatHex(Crypto.digest("SHA-256", "compat".getBytes(StandardCharsets.UTF_8)));
        try (var fixture = getClass().getResourceAsStream("/version-1.vault")) {
            assertNotNull(fixture);
            Files.copy(fixture, directory.resolve(name + ".vault"));
        }
        try (var store = new VaultStore(directory);
             var session = store.signIn("compat", "example master only".toCharArray())) {
            assertEquals(Mode.values().length, session.entries().size());
            for (Entry entry : session.entries()) {
                Mode mode = Mode.valueOf(entry.title());
                assertEquals(mode, entry.login().mode());
                assertEquals(mode, entry.password().mode());
                if (mode.reversible) {
                    assertEquals("учебный логин", session.reveal(entry.login()));
                    assertEquals("учебный пароль", session.reveal(entry.password()));
                } else {
                    assertTrue(entry.login().matches("учебный логин".toCharArray()));
                    assertTrue(entry.password().matches("учебный пароль".toCharArray()));
                }
            }
        }
    }

    @Test
    void searchOnlyMatchesTitles() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            for (String title : List.of("Рабочая почта", "Форум", "Личная почта")) {
                store.upsert(session, -1, title, Mode.PLAIN, "username".toCharArray(),
                        Mode.PLAIN, "secret".toCharArray());
            }
            assertEquals(List.of("Рабочая почта", "Личная почта"),
                    session.search("  ПОЧТА ").stream().map(Entry::title).toList());
            assertEquals(session.entries(), session.search(" "));
            assertTrue(session.search("username").isEmpty());
            assertTrue(session.search("secret").isEmpty());
        }
    }

    @Test
    void closedSessionBlocksAccess() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Сайт", Mode.PLAIN, "user".toCharArray(), Mode.PLAIN, "pw".toCharArray());
            StoredValue field = session.entries().getFirst().password();
            session.close();
            assertThrows(IllegalStateException.class, () -> session.reveal(field));
            assertThrows(IllegalStateException.class, () -> store.remove(session, 0));
            assertTrue(session.search("").isEmpty());
        }
    }

    @Test
    void invalidEditKeepsOriginalEntry() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Сайт", Mode.PLAIN, "user".toCharArray(), Mode.BASE64, "pw".toCharArray());
            byte[] before = Files.readAllBytes(vaultFile());
            var error = assertThrows(VaultException.class, () -> store.upsert(session, 0, "Правка",
                    Mode.PLAIN, "new".toCharArray(), Mode.FEISTEL, new char[0]));
            assertTrue(error.getMessage().contains("Пароль"));
            assertArrayEquals(before, Files.readAllBytes(vaultFile()));
            assertEquals("user", session.reveal(session.entries().getFirst().login()));
        }
    }

    @Test
    void entriesSurviveRestart() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Тестовый портал", Mode.PLAIN, "visible-user".toCharArray(),
                    Mode.FEISTEL, "пример🔐".toCharArray());
            store.upsert(session, -1, "Почта", Mode.BASE64, "mail".toCharArray(),
                    Mode.SALTED, "mail-password".toCharArray());
        }
        try (var store = new VaultStore(directory);
             var session = store.signIn(" DEMO ", ACCOUNT_PASSWORD.toCharArray())) {
            assertEquals(2, session.entries().size());
            Entry first = session.entries().getFirst();
            assertEquals("Тестовый портал", first.title());
            assertEquals("visible-user", session.reveal(first.login()));
            assertEquals("пример🔐", session.reveal(first.password()));
            Entry second = session.entries().getLast();
            assertEquals("mail", session.reveal(second.login()));
            assertTrue(second.password().matches("mail-password".toCharArray()));
        }
        String contents = Files.readString(vaultFile(), StandardCharsets.ISO_8859_1);
        assertFalse(contents.contains(ACCOUNT));
        assertFalse(contents.contains(ACCOUNT_PASSWORD));
        assertFalse(contents.contains("visible-user"));
        assertFalse(contents.contains("mail-password"));
    }

    @Test
    void rejectsInvalidCredentials() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            assertThrows(IOException.class, () -> store.register(" DEMO ", ACCOUNT_PASSWORD.toCharArray()));
            assertThrows(IOException.class, () -> store.register("ok-account", "short".toCharArray()));
            assertThrows(IOException.class, () -> store.register("ab", ACCOUNT_PASSWORD.toCharArray()));
            String invalidLogin = "de\tmo";
            assertThrows(VaultException.class, () -> store.register(invalidLogin, ACCOUNT_PASSWORD.toCharArray()));
            assertThrows(VaultException.class, () -> store.signIn(invalidLogin, ACCOUNT_PASSWORD.toCharArray()));
            assertThrows(IOException.class, () -> store.signIn(ACCOUNT, "wrong passphrase".toCharArray()));
            assertThrows(IOException.class, () -> store.signIn("unknown", ACCOUNT_PASSWORD.toCharArray()));
        }
    }

    @Test
    void accountsHaveSeparateVaults() throws Exception {
        try (var store = new VaultStore(directory)) {
            try (var first = registerDemo(store)) {
                store.upsert(first, -1, "Запись", Mode.PLAIN, "login".toCharArray(),
                        Mode.PLAIN, "password".toCharArray());
            }
            try (var second = store.register("second-user", ACCOUNT_PASSWORD.toCharArray())) {
                assertTrue(second.entries().isEmpty());
            }
            try (var first = signInAsDemo(store)) {
                assertEquals(1, first.entries().size());
            }
        }
    }

    @Test
    void passwordChangeWipesOldPassword() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            Entry first = store.upsert(session, -1, "Сайт", Mode.BASE64, "login".toCharArray(),
                    Mode.PLAIN, "old".toCharArray());
            Entry edited = store.upsert(session, 0, "Сайт", Mode.BASE64, new char[0],
                    Mode.PLAIN, "new".toCharArray());

            assertSame(edited, session.entries().getFirst());
            assertArrayEquals(new byte[3], first.password().data());
            assertEquals("login", session.reveal(edited.login()));
            assertEquals("new", session.reveal(edited.password()));
        }
    }

    @Test
    void changingPasswordModeKeepsLogin() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Портал", Mode.BASE64, "demo-user".toCharArray(),
                    Mode.MD5, "old-secret".toCharArray());
            assertThrows(IOException.class, () -> store.upsert(session, 0, "Портал", Mode.PLAIN, new char[0],
                    Mode.MD5, new char[0]));
            store.upsert(session, 0, "Другой портал", Mode.BASE64, new char[0],
                    Mode.SALTED, "new-secret".toCharArray());
            Entry updated = session.entries().getFirst();
            assertEquals("Другой портал", updated.title());
            assertEquals("demo-user", session.reveal(updated.login()));
            assertTrue(updated.password().matches("new-secret".toCharArray()));
        }
    }

    @Test
    void deletedEntryStaysDeletedAfterSignIn() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Портал", Mode.BASE64, "demo-user".toCharArray(),
                    Mode.MD5, "old-secret".toCharArray());
            store.remove(session, 0);
            assertTrue(session.entries().isEmpty());
        }
        try (var store = new VaultStore(directory);
             var session = signInAsDemo(store)) {
            assertTrue(session.entries().isEmpty());
        }
    }

    @Test
    void rejectsDamagedVault() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            Path file = vaultFile();
            byte[] content = Files.readAllBytes(file);
            content[content.length - 1] ^= 1;
            Files.write(file, content);
            assertThrows(IOException.class, () -> signInAsDemo(store));
            Files.write(file, new byte[5]);
            assertThrows(IOException.class, () -> signInAsDemo(store));
        }
    }

    @Test
    void signingInClosesPreviousSession() throws Exception {
        try (var store = new VaultStore(directory);
             var first = registerDemo(store);
             var current = signInAsDemo(store)) {
            assertThrows(VaultException.class, () -> store.signIn(ACCOUNT, "incorrect".toCharArray()));
            store.upsert(current, -1, "Почта", Mode.PLAIN, "login".toCharArray(),
                    Mode.FEISTEL, "password".toCharArray());
            byte[] saved = Files.readAllBytes(vaultFile());
            assertThrows(IllegalStateException.class, () -> store.upsert(first, -1, "Другая запись",
                    Mode.PLAIN, "other".toCharArray(), Mode.PLAIN, "stale".toCharArray()));
            assertArrayEquals(saved, Files.readAllBytes(vaultFile()));
        }
    }

    @Test
    void closingStoreEndsSession() throws Exception {
        VaultStore store = new VaultStore(directory);
        VaultStore.Session session;
        try (store) {
            session = registerDemo(store);
            store.upsert(session, -1, "Почта", Mode.PLAIN, "login".toCharArray(),
                    Mode.PLAIN, "password".toCharArray());
        }
        assertTrue(session.entries().isEmpty());
        assertThrows(IllegalStateException.class, () -> store.register("other", ACCOUNT_PASSWORD.toCharArray()));
        assertThrows(IllegalStateException.class, () -> signInAsDemo(store));
    }

    @Test
    void canRetryFailedSave() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            store.upsert(session, -1, "Почта", Mode.PLAIN, "login".toCharArray(),
                    Mode.FEISTEL, "before".toCharArray());
            Path file = vaultFile();
            Path backup = directory.resolve("original");
            Files.move(file, backup);
            // Каталог на месте файла заставляет ОС отклонить атомарную замену.
            Files.createDirectory(file);
            assertThrows(IOException.class, () -> store.upsert(session, 0, "Изменение",
                    Mode.PLAIN, new char[0], Mode.FEISTEL, "after".toCharArray()));
            assertThrows(IOException.class, () -> store.remove(session, 0));
            Entry original = session.entries().getFirst();
            assertEquals("Почта", original.title());
            assertEquals("before", session.reveal(original.password()));
            try (var files = Files.list(directory)) {
                assertTrue(files.noneMatch(path -> path.toString().endsWith(".tmp")));
            }
            Files.delete(file);
            Files.move(backup, file);
            store.upsert(session, 0, "Изменение", Mode.PLAIN, new char[0], Mode.FEISTEL, "after".toCharArray());
            try (var reopened = signInAsDemo(store)) {
                assertEquals("after", reopened.reveal(reopened.entries().getFirst().password()));
            }
        }
    }

    @Test
    void invalidChangesLeaveFileIntact() throws Exception {
        try (var store = new VaultStore(directory);
             var session = registerDemo(store)) {
            byte[] saved = Files.readAllBytes(vaultFile());
            for (int index : new int[]{-2, 0, 1000}) {
                assertThrows(VaultException.class, () -> store.remove(session, index));
                assertThrows(VaultException.class, () -> store.upsert(session, index, "Портал",
                        Mode.PLAIN, "user".toCharArray(), Mode.PLAIN, "password".toCharArray()));
            }
            assertThrows(VaultException.class, () -> store.upsert(session, -1, "я".repeat(121),
                    Mode.PLAIN, "user".toCharArray(), Mode.PLAIN, "pw".toCharArray()));
            assertThrows(VaultException.class, () -> store.upsert(session, -1, "Портал",
                    Mode.BASE64, "user".toCharArray(), Mode.PLAIN, "я".repeat(1025).toCharArray()));
            assertTrue(session.entries().isEmpty());
            assertArrayEquals(saved, Files.readAllBytes(vaultFile()));
        }
    }

    @Test
    void directoryStaysLockedUntilClose() throws Exception {
        try (var store = new VaultStore(directory)) {
            assertThrows(IOException.class, () -> new VaultStore(directory));
        }
        try (var reopened = new VaultStore(directory);
             var session = reopened.register(ACCOUNT, ACCOUNT_PASSWORD.toCharArray())) {
            assertTrue(session.entries().isEmpty());
        }
    }

    private static VaultStore.Session registerDemo(VaultStore store) throws IOException, GeneralSecurityException {
        return store.register(ACCOUNT, ACCOUNT_PASSWORD.toCharArray());
    }

    private static VaultStore.Session signInAsDemo(VaultStore store) throws IOException, GeneralSecurityException {
        return store.signIn(ACCOUNT, ACCOUNT_PASSWORD.toCharArray());
    }

    private Path vaultFile() throws IOException {
        try (var files = Files.list(directory)) {
            return files.filter(file -> file.getFileName().toString().endsWith(".vault"))
                    .findFirst().orElseThrow();
        }
    }
}
