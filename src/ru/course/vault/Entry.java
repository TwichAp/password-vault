package ru.course.vault;

/** Объединяет название записи, логин и пароль. */
record Entry(String title, StoredValue login, StoredValue password) {
    /** Обнуляет массивы обоих полей записи. */
    void clear() {
        login.clear();
        password.clear();
    }
}
