package ru.course.vault;

/** Запись в таблице. У логина и пароля могут быть разные режимы хранения. */
record Entry(String title, StoredValue login, StoredValue password) {
    /** Стирает оба значения, когда запись удалена или сессия закрыта. */
    void clear() {
        login.clear();
        password.clear();
    }
}
