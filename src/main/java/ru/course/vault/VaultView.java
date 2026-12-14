package ru.course.vault;

import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.util.function.Consumer;
import java.util.function.Function;

/** Таблица записей текущего аккаунта с поиском по названию. */
final class VaultView {
    private final VaultApplication app;
    private final Stage stage;
    private final VaultStore store;
    private final VaultStore.Session session;
    private final EntryDialog dialogs;
    private final TextField search = new TextField();
    private final Label emptyMessage = new Label();
    private final Label count = new Label();
    private final TableView<Entry> table = new TableView<>();
    private final BorderPane root = new BorderPane();

    /** Таблица и диалоги работают с одной сессией до выхода из аккаунта. */
    VaultView(VaultApplication app, Stage stage, VaultStore store, VaultStore.Session session) {
        this.app = app;
        this.stage = stage;
        this.store = store;
        this.session = session;
        dialogs = new EntryDialog(app, stage, store, session);
    }

    /** При первом показе выводит все записи и ставит курсор в строку поиска. */
    Parent content() {
        table.setId("entries");
        table.setPlaceholder(emptyMessage);
        table.getSelectionModel().setSelectionMode(SelectionMode.SINGLE);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.getColumns().add(column("Название", Entry::title, 300));
        table.getColumns().add(column("Хранение логина", entry -> entry.login().mode().toString(), 180));
        table.getColumns().add(column("Хранение пароля", entry -> entry.password().mode().toString(), 180));
        root.setPrefSize(800, 480);
        search.setPromptText("Поиск по названию");
        search.setAccessibleText("Поиск по названию записи");
        search.textProperty().addListener((source, previous, current) ->
                refresh(table.getSelectionModel().getSelectedItem()));
        root.setTop(new VBox(header(), toolbar()));
        root.setCenter(table);
        HBox status = new HBox(16, count, new Label("Пользователь: " + session.login));
        status.getStyleClass().add("status-line");
        root.setBottom(status);
        refresh(null);
        Platform.runLater(search::requestFocus);
        return root;
    }

    /** Верхняя строка с названием списка и кнопкой выхода из аккаунта. */
    private HBox header() {
        Button signOut = new Button("Выйти из аккаунта");
        signOut.setOnAction(event -> app.signOut());
        HBox header = new HBox(12, VaultApplication.heading("Мои записи"), spacer(), signOut);
        header.getStyleClass().add("list-header");
        header.setAlignment(Pos.CENTER_LEFT);
        return header;
    }

    /** Добавлять записи и пользоваться поиском можно даже при пустой таблице. */
    private HBox toolbar() {
        Button add = new Button("Добавить");
        add.setMinWidth(Region.USE_PREF_SIZE);
        add.getStyleClass().add("primary");
        add.setOnAction(event -> edit(null));
        Button open = selectedAction("Открыть", dialogs::showValues);
        Button edit = selectedAction("Изменить", this::edit);
        Button remove = selectedAction("Удалить", this::remove);
        search.setPrefWidth(210);
        search.setMinWidth(140);
        HBox tools = new HBox(6, add, open, edit, remove, spacer(), search);
        tools.getStyleClass().add("list-tools");
        tools.setAlignment(Pos.CENTER_LEFT);
        return tools;
    }

    /** Отодвигает поиск или кнопку выхода к правому краю окна. */
    private static Region spacer() {
        Region space = new Region();
        HBox.setHgrow(space, Priority.ALWAYS);
        return space;
    }

    /** Отключает сортировку по столбцу, чтобы таблица сохраняла порядок записей из файла. */
    private static TableColumn<Entry, String> column(String title, Function<Entry, String> value, double width) {
        TableColumn<Entry, String> column = new TableColumn<>(title);
        column.setCellValueFactory(cell -> new ReadOnlyStringWrapper(value.apply(cell.getValue())));
        column.setSortable(false);
        column.setMinWidth(135);
        column.setPrefWidth(width);
        return column;
    }

    /** Кнопка доступна, пока в таблице выбрана строка. */
    private Button selectedAction(String label, Consumer<Entry> action) {
        Button button = new Button(label);
        button.setMinWidth(Region.USE_PREF_SIZE);
        var selected = table.getSelectionModel().selectedItemProperty();
        button.disableProperty().bind(selected.isNull());
        button.setOnAction(event -> action.accept(selected.get()));
        return button;
    }

    /** После сохранения снимает фильтр, если он скрывает изменённую или новую запись. */
    private void edit(Entry entry) {
        int index = entry == null ? -1 : session.entries().indexOf(entry);
        dialogs.edit(index, entry, saved -> {
            refresh(saved);
            if (table.getSelectionModel().isEmpty()) {
                search.clear();
                table.getSelectionModel().select(saved);
            }
        });
    }

    /** После подтверждения удаляет запись по её индексу в полном списке. Номер строки в поиске может отличаться. */
    private void remove(Entry entry) {
        if (!confirmRemoval(entry)) return;
        int index = session.entries().indexOf(entry);
        app.run(root, "Удаление записи", () -> {
            store.remove(session, index);
            return null;
        }, ignored -> refresh(null));
    }

    /** При открытии диалога фокус стоит на «Отмена», чтобы случайное нажатие Enter не удалило запись. */
    private boolean confirmRemoval(Entry entry) {
        ButtonType delete = new ButtonType("Удалить", ButtonBar.ButtonData.OTHER);
        Alert question = VaultApplication.alert(stage, Alert.AlertType.CONFIRMATION, "Удаление записи",
                "Удалить запись «" + entry.title() + "»?", delete, VaultApplication.CANCEL);
        Button cancel = (Button) question.getDialogPane().lookupButton(VaultApplication.CANCEL);
        cancel.setDefaultButton(true);
        question.setOnShown(event -> cancel.requestFocus());
        return question.showAndWait().orElse(VaultApplication.CANCEL) == delete;
    }

    /** Восстанавливает выделение, если запись видна после фильтрации. */
    private void refresh(Entry preferred) {
        table.getItems().setAll(session.search(search.getText()));
        int total = session.entries().size();
        count.setText(search.getText().isBlank() ? "Записей: " + total
                : "Найдено: " + table.getItems().size() + " из " + total);
        emptyMessage.setText(total == 0 ? "Пока нет записей. Нажмите «Добавить»."
                : "Записей с таким названием нет.");
        table.getSelectionModel().clearSelection();
        if (preferred != null) {
            int visibleRow = table.getItems().indexOf(preferred);
            if (visibleRow >= 0) table.getSelectionModel().select(visibleRow);
        }
    }
}
