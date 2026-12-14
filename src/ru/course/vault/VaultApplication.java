package ru.course.vault;

import javafx.application.Application;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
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

/** Управляет входом и жизненным циклом графического приложения. */
public final class VaultApplication extends Application {
    static final Logger LOG = LogManager.getLogger(VaultApplication.class);
    static final ButtonType CANCEL = new ButtonType("Отмена", ButtonBar.ButtonData.CANCEL_CLOSE);
    static final ButtonType CLOSE = new ButtonType("Закрыть", ButtonBar.ButtonData.CANCEL_CLOSE);
    private Stage stage;
    private VaultStore store;
    private VaultStore.Session session;
    private boolean busy;

    /** Открывает каталог приложения и выводит форму входа. */
    @Override
    public void start(Stage primaryStage) {
        stage = primaryStage;
        stage.setTitle("Менеджер паролей");
        stage.setOnCloseRequest(event -> { if (busy) event.consume(); });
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
        endSession();
        if (store != null) {
            try {
                store.close();
            } catch (IOException e) {
                LOG.warn("Не удалось освободить блокировку каталога ({})", e.getClass().getSimpleName());
            }
        }
        LOG.info("Приложение закрыто");
    }

    /** Выбирает локальный каталог пользователя или путь, указанный при запуске. */
    private static Path dataDirectory() {
        String override = System.getProperty("vault.dataDir");
        if (override != null && !override.isBlank()) return Path.of(override);
        String localData = System.getenv("LOCALAPPDATA");
        if (localData != null && !localData.isBlank()) return Path.of(localData, "CoursePasswordVault", "data");
        return Path.of(System.getProperty("user.home"), ".course-password-vault", "data");
    }

    /** Показывает форму регистрации или входа и подставляет ранее введённый логин. */
    private void showAuth(boolean registration, String rememberedLogin) {
        TextField login = new TextField(rememberedLogin);
        login.setAccessibleText("Логин");
        PasswordField password = passwordField("Пароль");
        PasswordField confirmation = passwordField("Повторите пароль");

        Button submit = new Button(registration ? "Зарегистрироваться" : "Войти");
        submit.getStyleClass().add("primary");
        submit.setDefaultButton(true);
        Button switchMode = new Button(registration ? "Вернуться ко входу" : "Создать аккаунт");
        switchMode.setOnAction(event -> showAuth(!registration, login.getText()));
        VBox fields = new VBox(12, heading(registration ? "Регистрация" : "Вход в хранилище"),
                labeledField(registration ? "Логин (3–64 символа)" : "Логин", login),
                labeledField(registration ? "Пароль (от 12 символов)" : "Пароль", password));
        if (registration) fields.getChildren().add(labeledField("Повторите пароль", confirmation));
        fields.setPadding(new Insets(20, 24, 22, 24));
        HBox actions = new HBox(8, submit, switchMode);
        actions.getStyleClass().add("form-actions");
        VBox form = new VBox(fields, actions);
        form.setPrefWidth(410);
        submit.setOnAction(event -> authenticate(form, registration, login.getText(), password, confirmation));
        showForm(form);
    }

    /** При выходе возвращает окно к размеру формы входа. */
    private void showForm(VBox form) {
        stage.setMinWidth(0);
        stage.setMinHeight(0);
        stage.setMaximized(false);
        stage.setResizable(false);
        setScreen(form);
    }

    /** Подпись остаётся видна после ввода текста и переводит фокус в своё поле. */
    private static VBox labeledField(String caption, TextField field) {
        Label label = new Label(caption);
        label.setLabelFor(field);
        field.setPromptText(null);
        return new VBox(4, label, field);
    }

    /** Проверяет подтверждение и выполняет вход или регистрацию в фоновом потоке. */
    private void authenticate(Node form, boolean registration, String login, PasswordField field,
                              PasswordField confirmation) {
        char[] password = field.getText().toCharArray();
        if (registration) {
            char[] repeated = takePassword(confirmation);
            boolean equal = Arrays.equals(password, repeated);
            Arrays.fill(repeated, '\0');
            if (!equal) {
                Arrays.fill(password, '\0');
                showMessage(stage, Alert.AlertType.ERROR, "Регистрация", "Пароли не совпадают.");
                confirmation.requestFocus();
                return;
            }
        }
        field.clear();
        run(form, stage, registration ? "Регистрация" : "Вход", () -> {
            try {
                if (registration) return store.register(login, password);
                return store.signIn(login, password);
            } finally {
                Arrays.fill(password, '\0');
            }
        }, this::showVault);
    }

    /** Открывает таблицу с записями после успешного входа. */
    private void showVault(VaultStore.Session opened) {
        session = opened;
        stage.setResizable(true);
        stage.setMinWidth(600);
        stage.setMinHeight(340);
        setScreen(new VaultView(this, stage, store, session).content());
    }

    /** Возвращает пользователя к форме входа и очищает данные активной сессии. */
    void signOut() {
        if (busy) return;
        String login = session.login;
        endSession();
        LOG.info("Хранилище заблокировано");
        showAuth(false, login);
    }

    /** Освобождает данные сессии, если пользователь вошёл в аккаунт. */
    private void endSession() {
        if (session != null) {
            session.close();
            session = null;
        }
    }

    /** Подбирает размер окна по форме входа или таблице записей. */
    private void setScreen(javafx.scene.Parent content) {
        if (stage.getScene() == null) {
            stage.setScene(new Scene(content));
            stage.getScene().getStylesheets().add(stylesheet());
        } else {
            stage.getScene().setRoot(content);
        }
        stage.sizeToScene();
    }

    /** Выполняет одну операцию хранилища и возвращает результат в поток JavaFX. */
    <T> void run(Node region, Window owner, String operation, Callable<T> work, Consumer<T> success) {
        busy = true;
        region.setDisable(true);
        owner.getScene().setCursor(javafx.scene.Cursor.WAIT);
        Task<T> task = new Task<>() {
            /** Выполняет операцию вне потока интерфейса. */
            @Override
            protected T call() throws Exception { return work.call(); }
        };
        task.setOnSucceeded(event -> {
            finish(region, owner);
            LOG.info("Операция завершена: {}", operation);
            success.accept(task.getValue());
        });
        task.setOnFailed(event -> {
            finish(region, owner);
            Throwable failure = task.getException();
            LOG.warn("Операция отклонена: {} ({})", operation, failure.getClass().getSimpleName());
            showMessage(owner, Alert.AlertType.ERROR, operation, friendlyMessage(failure));
        });
        Thread.ofVirtual().name("vault-operation").start(task);
    }

    /** Восстанавливает доступность формы после завершения фоновой операции. */
    private void finish(Node region, Window owner) {
        busy = false;
        region.setDisable(false);
        owner.getScene().setCursor(javafx.scene.Cursor.DEFAULT);
    }

    /** Возвращает состояние фоновой операции для обработчиков закрытия окон. */
    boolean isBusy() { return busy; }

    /** Формирует сообщение ошибки для интерфейса без данных из технического исключения. */
    private static String friendlyMessage(Throwable failure) {
        if (failure instanceof VaultException) return failure.getMessage();
        if (failure instanceof AccessDeniedException) return "Нет доступа к папке хранилища.";
        if (failure instanceof IOException) {
            return "Ошибка чтения или записи. Проверьте папку хранилища и свободное место.";
        }
        return "Не удалось обработать данные хранилища.";
    }

    /** Показывает сообщение в модальном окне. */
    static void showMessage(Window owner, Alert.AlertType type, String title, String message) {
        alert(owner, type, title, message, CLOSE).showAndWait();
    }

    /** Создаёт оформленное модальное окно сообщения или подтверждения. */
    static Alert alert(Window owner, Alert.AlertType type, String title, String message, ButtonType... buttons) {
        Alert alert = new Alert(type, message, buttons);
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.getDialogPane().getStylesheets().add(stylesheet());
        return alert;
    }

    /** Загружает адрес общей таблицы стилей. */
    static String stylesheet() {
        return Objects.requireNonNull(VaultApplication.class.getResource("/vault.css")).toExternalForm();
    }

    /** Создаёт заголовок экрана. */
    static Label heading(String title) {
        Label label = new Label(title);
        label.getStyleClass().add("heading");
        label.setAlignment(Pos.CENTER_LEFT);
        return label;
    }

    /** Создаёт поле для скрытого ввода данных. */
    static PasswordField passwordField(String prompt) {
        PasswordField field = new PasswordField();
        field.setPromptText(prompt);
        field.setAccessibleText(prompt);
        return field;
    }

    /** Получает значение поля в массиве символов и удаляет текст из поля. */
    static char[] takePassword(PasswordField field) {
        char[] value = field.getText().toCharArray();
        field.clear();
        return value;
    }
}
