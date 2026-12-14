package ru.course.vault;

import java.io.IOException;

/** Ошибка хранилища с сообщением, которое можно показать владельцу аккаунта. */
final class VaultException extends IOException {
    /** Сохраняет подсказку для формы входа или редактора записи. */
    VaultException(String message) {
        super(message);
    }

    /** Сохраняет причину ошибки блокировки каталога. */
    VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
