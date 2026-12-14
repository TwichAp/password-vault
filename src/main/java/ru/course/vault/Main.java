package ru.course.vault;

import javafx.application.Application;

/** Точка входа для команды {@code java -jar password-vault.jar}. */
public final class Main {
    /** Для запуска достаточно статического метода {@link #main}. */
    private Main() {}

    /**
     * Передаёт управление JavaFX, которая вызывает {@link VaultApplication#start}.
     * @param args аргументы командной строки
     */
    public static void main(String[] args) {
        Application.launch(VaultApplication.class, args);
    }
}
