package ru.course.vault;

import javafx.application.Application;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Cursor;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

/** Главное окно менеджера паролей. После входа на месте формы появляется таблица записей. */
public final class VaultApplication extends Application {
    static final Logger LOG = LogManager.getLogger(VaultApplication.class);
    static final ButtonType CANCEL = new ButtonType("Отмена", ButtonBar.ButtonData.CANCEL_CLOSE);
    static final ButtonType CLOSE = new ButtonType("Закрыть", ButtonBar.ButtonData.CANCEL_CLOSE);
    private Stage stage;
    private VaultStore store;
    private VaultStore.Session session;
    private boolean busy;

    /** Открывает хранилище перед показом формы входа. Если каталог занят, объясняет причину и завершает работу. */
    @Override
    public void start(Stage primaryStage) {
        stage = primaryStage;
        stage.setTitle("Менеджер паролей");
        stage.setOnCloseRequest(event -> {
            if (busy) event.consume();
        });
        try {
            store = new VaultStore(dataDirectory());
        } catch (IOException | RuntimeException e) {
            LOG.error("Не удалось открыть хранилище ({})", e.getClass().getSimpleName());
            showMessage(null, Alert.AlertType.ERROR, "Запуск приложения", friendlyMessage(e));
            return;
        }
        showAuth(false, "");
        stage.show();
        LOG.info("Приложение запущено");
    }

    /** Закрывает активную сессию и освобождает блокировку каталога. */
    @Override
    public void stop() {
        if (store != null) {
            try {
                store.close();
            } catch (IOException e) {
                LOG.warn("Не удалось освободить блокировку каталога ({})", e.getClass().getSimpleName());
            }
        }
        LOG.info("Приложение закрыто");
    }

    /** Параметр {@code -Dvault.dataDir} позволяет запустить приложение с отдельным каталогом данных. */
    private static Path dataDirectory() {
        String override = System.getProperty("vault.dataDir");
        if (override != null && !override.isBlank()) return Path.of(override);
        String localData = System.getenv("LOCALAPPDATA");
        if (localData != null && !localData.isBlank()) return Path.of(localData, "CoursePasswordVault", "data");
        return Path.of(System.getProperty("user.home"), ".course-password-vault", "data");
    }

    /** При переключении между входом и регистрацией сохраняется только введённый логин. */
    private void showAuth(boolean registration, String rememberedLogin) {
        TextField login = new TextField(rememberedLogin);
        login.setAccessibleText("Логин");
        PasswordField password = passwordField("Пароль");
        PasswordField confirmation = registration ? passwordField("Повторите пароль") : null;

        Button submit = new Button(registration ? "Зарегистрироваться" : "Войти");
        submit.getStyleClass().add("primary");
        submit.setDefaultButton(true);
        Button switchMode = new Button(registration ? "Вернуться ко входу" : "Создать аккаунт");
        switchMode.setOnAction(event -> showAuth(!registration, login.getText()));
        VBox fields = new VBox(12, heading(registration ? "Регистрация" : "Вход в хранилище"),
                labeledField(registration ? "Логин (3–64 символа)" : "Логин", login),
                labeledField(registration ? "Пароль (от 12 символов)" : "Пароль", password));
        if (registration) {
            fields.getChildren().add(labeledField("Повторите пароль", confirmation));
        }
        fields.setPadding(new Insets(20, 24, 22, 24));
        HBox actions = new HBox(8, submit, switchMode);
        actions.getStyleClass().add("form-actions");
        VBox form = new VBox(fields, actions);
        form.setPrefWidth(410);
        submit.setOnAction(event -> authenticate(form, login.getText(), password, confirmation));
        showForm(form);
    }

    /** Возвращает форме входа фиксированный размер, даже если таблица была развёрнута на весь экран. */
    private void showForm(VBox form) {
        stage.setMinWidth(0);
        stage.setMinHeight(0);
        stage.setMaximized(false);
        stage.setResizable(false);
        setScreen(form);
    }

    /** Ставит подпись над полем, чтобы она оставалась видна после ввода. */
    private static VBox labeledField(String caption, TextField field) {
        Label label = new Label(caption);
        label.setLabelFor(field);
        field.setPromptText(null);
        return new VBox(4, label, field);
    }

    /** При опечатке достаточно исправить подтверждение. Первый пароль остаётся в форме. */
    private void authenticate(Node form, String login, PasswordField field, PasswordField confirmation) {
        boolean registration = confirmation != null;
        if (registration) {
            boolean matches = field.getText().equals(confirmation.getText());
            confirmation.clear();
            if (!matches) {
                showMessage(stage, Alert.AlertType.ERROR, "Регистрация", "Пароли не совпадают.");
                confirmation.requestFocus();
                return;
            }
        }
        char[] password = takePassword(field);
        run(form, registration ? "Регистрация" : "Вход", () -> {
            try {
                return registration ? store.register(login, password) : store.signIn(login, password);
            } finally {
                Arrays.fill(password, '\0');
            }
        }, this::showVault);
    }

    /** Показывает записи открытого аккаунта и разрешает менять размер окна. */
    private void showVault(VaultStore.Session opened) {
        session = opened;
        stage.setResizable(true);
        stage.setMinWidth(600);
        stage.setMinHeight(340);
        setScreen(new VaultView(this, stage, store, session).content());
    }

    /** Закрывает сессию и подставляет прежний логин в форму входа. */
    void signOut() {
        if (busy) return;
        String login = session.login;
        session.close();
        session = null;
        LOG.info("Выход из аккаунта");
        showAuth(false, login);
    }

    /** Меняет содержимое окна, сохраняя сцену и её стили. */
    private void setScreen(Parent content) {
        if (stage.getScene() == null) {
            stage.setScene(new Scene(content));
            stage.getScene().getStylesheets().add(stylesheet());
        } else {
            stage.getScene().setRoot(content);
        }
        stage.sizeToScene();
    }

    /**
     * На время работы с хранилищем блокирует только ту форму, откуда пришёл запрос.
     * Обработчик успешного завершения вызывается в потоке JavaFX.
     */
    <T> void run(Node region, String operation, Callable<T> work, Consumer<T> success) {
        setBusy(region, true);
        Task<T> task = new Task<>() {
            /** Длительные вычисления и запись файла выполняются в виртуальном потоке. */
            @Override
            protected T call() throws Exception {
                return work.call();
            }
        };
        task.setOnSucceeded(event -> {
            setBusy(region, false);
            LOG.info("Операция завершена: {}", operation);
            success.accept(task.getValue());
        });
        task.setOnFailed(event -> {
            setBusy(region, false);
            Throwable failure = task.getException();
            LOG.warn("Операция отклонена: {} ({})", operation, failure.getClass().getSimpleName());
            showMessage(region.getScene().getWindow(), Alert.AlertType.ERROR, operation, friendlyMessage(failure));
        });
        Thread.ofVirtual().name("vault-operation").start(task);
    }

    /** Пока операция не завершилась, форму нельзя отправить повторно или закрыть. */
    private void setBusy(Node region, boolean busy) {
        this.busy = busy;
        region.setDisable(busy);
        region.getScene().setCursor(busy ? Cursor.WAIT : Cursor.DEFAULT);
    }

    /** Диалог проверяет этот флаг, прежде чем разрешить закрытие. */
    boolean isBusy() {
        return busy;
    }

    /** Показывает текст {@link VaultException}, а для остальных ошибок подбирает понятное сообщение. */
    private static String friendlyMessage(Throwable failure) {
        if (failure instanceof VaultException) return failure.getMessage();
        if (failure instanceof AccessDeniedException) return "Нет доступа к папке хранилища.";
        if (failure instanceof IOException) {
            return "Ошибка чтения или записи. Проверьте папку хранилища и свободное место.";
        }
        return "Не удалось обработать данные хранилища.";
    }

    /** Ждёт, пока пользователь закроет сообщение. */
    static void showMessage(Window owner, Alert.AlertType type, String title, String message) {
        alert(owner, type, title, message, CLOSE).showAndWait();
    }

    /** Готовит окно с заданными кнопками. При ошибке запуска родительского окна ещё нет. */
    static Alert alert(Window owner, Alert.AlertType type, String title, String message, ButtonType... buttons) {
        Alert alert = new Alert(type, message, buttons);
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.getDialogPane().getStylesheets().add(stylesheet());
        return alert;
    }

    /** Адрес {@code vault.css} внутри JAR для основного окна и диалогов. */
    static String stylesheet() {
        return Objects.requireNonNull(VaultApplication.class.getResource("/vault.css")).toExternalForm();
    }

    /** Заголовок формы входа, регистрации или списка записей. */
    static Label heading(String title) {
        Label label = new Label(title);
        label.getStyleClass().add("heading");
        label.setAlignment(Pos.CENTER_LEFT);
        return label;
    }

    /** Поле со скрытым вводом. Подсказка служит и названием для экранного диктора. */
    static PasswordField passwordField(String prompt) {
        PasswordField field = new PasswordField();
        field.setPromptText(prompt);
        field.setAccessibleText(prompt);
        return field;
    }

    /** Забирает пароль из формы и очищает поле. После работы вызывающий метод должен обнулить массив. */
    static char[] takePassword(PasswordField field) {
        char[] value = field.getText().toCharArray();
        field.clear();
        return value;
    }
}
