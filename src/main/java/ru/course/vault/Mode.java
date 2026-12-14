package ru.course.vault;

/** Перечисляет форматы, в которых может храниться отдельное поле записи. */
enum Mode {
    PLAIN("Открытый текст", true),
    BASE64("Кодирование Base64", true),
    MD5("Хеш MD5", false),
    FEISTEL("Шифр Фейстеля", true),
    SALTED("PBKDF2 с солью", false);

    final boolean reversible;
    private final String label;

    /** Связывает режим с подписью и возможностью восстановления. */
    Mode(String label, boolean reversible) {
        this.label = label;
        this.reversible = reversible;
    }

    /** Возвращает название режима для интерфейса. */
    @Override
    public String toString() {
        return label;
    }
}
