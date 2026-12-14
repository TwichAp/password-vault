package ru.course.vault;

import javafx.application.Application;

/** Точка входа исполняемого JAR. */
public final class Main {
    /** Запрещает создание экземпляра класса запуска. */
    private Main() {}

    /**
     * Запускает графическое приложение.
     * @param args аргументы JavaFX
     */
    public static void main(String[] args) {
        Application.launch(VaultApplication.class, args);
    }
}
