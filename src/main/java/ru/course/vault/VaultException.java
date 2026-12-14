package ru.course.vault;

import java.io.IOException;

/** Ошибку этого типа можно показать пользователю без дополнительной обработки. */
final class VaultException extends IOException {
    /** Одна ошибка для повреждённого заголовка и для неверного формата записей. */
    static VaultException damagedFile() {
        return new VaultException("Файл хранилища повреждён или имеет неподдерживаемый формат.");
    }

    /** Сообщение попадёт в окно ошибки в исходном виде. */
    VaultException(String message) {
        super(message);
    }

    /** Оставляет техническую причину для диагностики, когда каталог уже занят. */
    VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
