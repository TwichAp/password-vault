package ru.course.vault;

/** Способ хранения логина или пароля внутри зашифрованного файла. */
enum Mode {
    PLAIN("Открытый текст", true),
    BASE64("Кодирование Base64", true),
    MD5("Хеш MD5", false),
    FEISTEL("Шифр Фейстеля", true),
    SALTED("PBKDF2 с солью", false);

    final boolean reversible;
    private final String label;

    /** Флаг {@code reversible} определяет, какую кнопку увидит пользователь — «Показать» или «Проверить». */
    Mode(String label, boolean reversible) {
        this.label = label;
        this.reversible = reversible;
    }

    /** В таблице и списке режимов используется русская подпись. В файл записывается {@code name()}. */
    @Override
    public String toString() {
        return label;
    }
}
