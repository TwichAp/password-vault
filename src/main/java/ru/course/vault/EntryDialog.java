package ru.course.vault;

import javafx.event.ActionEvent;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Window;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.function.Consumer;

/** Показывает формы редактирования, просмотра и проверки полей записи. */
final class EntryDialog {
    private final VaultApplication app;
    private final Window parent;
    private final VaultStore store;
    private final VaultStore.Session session;

    /** Привязывает диалоги к активному хранилищу и родительскому окну. */
    EntryDialog(VaultApplication app, Window parent, VaultStore store, VaultStore.Session session) {
        this.app = app;
        this.parent = parent;
        this.store = store;
        this.session = session;
    }

    /** Вызывает обработчик только после сохранения записи в хранилище. */
    void edit(int index, Entry entry, Consumer<Entry> onSaved) {
        boolean creating = entry == null;
        TextField title = new TextField(creating ? "" : entry.title());
        title.setPromptText("Например, учебный портал");
        FieldEditor login = new FieldEditor("Логин", creating ? null : entry.login());
        FieldEditor password = new FieldEditor("Пароль", creating ? null : entry.password());
        VBox content = body(new Label("Название записи"), title, login.form(), password.form(),
                hint("В режимах MD5 и PBKDF2 можно только проверить введённое значение."));
        if (!creating) {
            content.getChildren().add(hint("Заполните только те поля, которые хотите изменить. "
                    + "При смене режима введите значение заново."));
        }
        Dialog<ButtonType> dialog = dialog(creating ? "Добавление записи" : "Редактирование записи", content);
        configureSave(dialog, () -> save(dialog, index, title.getText(), login, password, onSaved));
        try {
            dialog.showAndWait();
        } finally {
            login.input.clear();
            password.input.clear();
        }
    }

    /** Оставляет форму открытой до успешной записи на диск. */
    private void configureSave(Dialog<ButtonType> dialog, Runnable onSave) {
        ButtonType save = new ButtonType("Сохранить", ButtonBar.ButtonData.OK_DONE);
        DialogPane pane = dialog.getDialogPane();
        pane.getButtonTypes().setAll(save, VaultApplication.CANCEL);
        Button saveButton = (Button) pane.lookupButton(save);
        ButtonBar.setButtonUniformSize(saveButton, false);
        saveButton.setPrefWidth(124);
        saveButton.getStyleClass().add("primary");
        saveButton.addEventFilter(ActionEvent.ACTION, event -> {
            event.consume();
            onSave.run();
        });
    }

    /** Передаёт данные формы на сохранение и закрывает окно после записи на диск. */
    private void save(Dialog<ButtonType> dialog, int index, String title, FieldEditor login,
                      FieldEditor password, Consumer<Entry> onSaved) {
        char[] loginText = login.input.getText().toCharArray();
        char[] passwordText = password.input.getText().toCharArray();
        Mode loginMode = login.mode.getValue();
        Mode passwordMode = password.mode.getValue();
        app.run(dialog.getDialogPane(), "Сохранение записи", () -> {
            try {
                return store.upsert(session, index, title, loginMode, loginText, passwordMode, passwordText);
            } finally {
                Arrays.fill(loginText, '\0');
                Arrays.fill(passwordText, '\0');
            }
        }, saved -> {
            dialog.close();
            onSaved.accept(saved);
        });
    }

    /** Показывает режимы полей и доступные для них операции. */
    void showValues(Entry entry) {
        VBox content = body();
        Dialog<ButtonType> dialog = dialog(entry.title(), content);
        DialogPane pane = dialog.getDialogPane();
        pane.getButtonTypes().add(VaultApplication.CLOSE);
        content.getChildren().setAll(valueViewer(pane, "Логин", entry.login()),
                valueViewer(pane, "Пароль", entry.password()));
        dialog.showAndWait();
    }

    /** Создаёт блок просмотра или проверки в зависимости от режима поля. */
    private VBox valueViewer(DialogPane pane, String name, StoredValue value) {
        Label label = new Label(name + " (" + value.mode() + ")");
        Node controls = value.mode().reversible ? revealControls(pane, value) : verifyControls(pane, value);
        return new VBox(6, label, controls);
    }

    /** Добавляет переключатель видимости для обратимого значения. */
    private HBox revealControls(DialogPane pane, StoredValue value) {
        TextField visible = new TextField();
        visible.setEditable(false);
        visible.setPromptText("Значение скрыто");
        Button toggle = new Button("Показать");
        toggle.setOnAction(event -> {
            if (!visible.getText().isEmpty()) {
                visible.clear();
                toggle.setText("Показать");
            } else {
                reveal(pane, value, visible, toggle);
            }
        });
        return fieldRow(visible, toggle);
    }

    /** Раскрывает значение и сообщает об ошибке чтения, если она возникла. */
    private void reveal(DialogPane pane, StoredValue value, TextField visible, Button toggle) {
        try {
            visible.setText(session.reveal(value));
            toggle.setText("Скрыть");
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            VaultApplication.LOG.warn("Не удалось прочитать поле ({})", e.getClass().getSimpleName());
            VaultApplication.showMessage(pane.getScene().getWindow(), Alert.AlertType.ERROR,
                    "Чтение записи", "Не удалось раскрыть значение поля.");
        }
    }

    /** Создаёт поле проверки хеша и выводит результат рядом с ним. */
    private VBox verifyControls(DialogPane pane, StoredValue value) {
        PasswordField input = VaultApplication.passwordField("Введите значение для проверки");
        Button verify = new Button("Проверить");
        Label result = new Label();
        result.setWrapText(true);
        input.textProperty().addListener((source, previous, current) -> result.setText(""));
        verify.disableProperty().bind(input.textProperty().isEmpty());
        verify.setOnAction(event -> verify(pane, value, input, result));
        return new VBox(4, fieldRow(input, verify), result);
    }

    /** Сравнивает хеш введённого значения с сохранённым. */
    private void verify(DialogPane pane, StoredValue value, PasswordField input, Label result) {
        char[] candidate = VaultApplication.takePassword(input);
        app.run(pane, "Проверка хеша", () -> {
            try {
                return candidate.length <= VaultStore.PASSWORD_LIMIT && value.matches(candidate);
            } finally {
                Arrays.fill(candidate, '\0');
            }
        }, matched -> result.setText(matched ? "Значение совпадает." : "Значение не совпадает."));
    }

    /** Создаёт модальное окно, которое нельзя закрыть во время сохранения или проверки. */
    private Dialog<ButtonType> dialog(String title, VBox content) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.initOwner(parent);
        dialog.setTitle(title);
        dialog.setOnCloseRequest(event -> {
            if (app.isBusy()) event.consume();
        });
        DialogPane pane = dialog.getDialogPane();
        pane.setContent(content);
        pane.getStylesheets().add(VaultApplication.stylesheet());
        pane.setPrefWidth(520);
        return dialog;
    }

    /** Поле занимает всё место, которое осталось рядом с кнопкой или списком режимов. */
    private static HBox fieldRow(TextField field, Node control) {
        HBox.setHgrow(field, Priority.ALWAYS);
        return new HBox(8, field, control);
    }

    /** Задаёт поля и интервалы для содержимого диалога. */
    private static VBox body(Node... children) {
        VBox box = new VBox(12, children);
        box.setPadding(new Insets(14, 17, 15, 17));
        return box;
    }

    /** Формирует многострочную подсказку формы. */
    private static Label hint(String text) {
        Label label = new Label(text);
        label.getStyleClass().add("muted");
        label.setWrapText(true);
        return label;
    }

    /** Объединяет ввод одного значения и выбор способа его хранения. */
    private static final class FieldEditor {
        private final String label;
        private final PasswordField input;
        private final ComboBox<Mode> mode = new ComboBox<>();

        /** Выбирает режим существующего значения или шифр для нового поля. */
        private FieldEditor(String label, StoredValue previous) {
            this.label = label;
            input = VaultApplication.passwordField(previous == null ? label : "Введите новое значение");
            mode.getItems().setAll(Mode.values());
            mode.setValue(previous == null ? Mode.FEISTEL : previous.mode());
            mode.setAccessibleText("Режим хранения · " + label);
            mode.setPrefWidth(190);
        }

        /** Возвращает строку редактора с подписью поля. */
        private VBox form() {
            return new VBox(6, new Label(label), fieldRow(input, mode));
        }
    }
}
