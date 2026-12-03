package com.passhouse.ui;

import com.passhouse.model.PasswordGroup;
import com.passhouse.storage.GroupIconStore;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Window;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Dialog for creating a group with an icon or changing an existing group's icon
 * from the 20 standard bundled icons or a locally downloaded URL image.
 */
final class GroupEditorDialog {

    private GroupEditorDialog() {
    }

    static Optional<Result> showAddGroup(
            Window owner,
            I18n i18n,
            ThemeManager themeManager,
            GroupIconStore iconStore
    ) {
        return showDialog(owner, i18n, themeManager, iconStore, true, "", PasswordGroup.DEFAULT_ICON);
    }

    static Optional<String> showChangeIcon(
            Window owner,
            I18n i18n,
            ThemeManager themeManager,
            GroupIconStore iconStore,
            String groupDisplayName,
            String currentIcon
    ) {
        return showDialog(owner, i18n, themeManager, iconStore, false, groupDisplayName, currentIcon)
                .map(Result::iconRef);
    }

    private static Optional<Result> showDialog(
            Window owner,
            I18n i18n,
            ThemeManager themeManager,
            GroupIconStore iconStore,
            boolean editName,
            String initialName,
            String initialIcon
    ) {
        Dialog<Result> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle(i18n.get(editName ? "group.dialog.add.title" : "group.icon.dialog.title"));
        themeManager.applyToDialog(dialog);

        ButtonType saveType = new ButtonType(
                i18n.get(editName ? "group.dialog.add.confirm" : "entry.dialog.save"),
                ButtonBar.ButtonData.OK_DONE
        );
        ButtonType cancelType = new ButtonType(i18n.get("entry.dialog.cancel"), ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().setAll(saveType, cancelType);

        final String[] selectedIcon = {
                (initialIcon == null || initialIcon.isBlank()) ? PasswordGroup.DEFAULT_ICON : initialIcon
        };

        StackPane previewIconBox = new StackPane();
        previewIconBox.getStyleClass().add("icon-preview-badge");
        previewIconBox.setMinSize(36, 36);
        previewIconBox.setPrefSize(36, 36);
        previewIconBox.setMaxSize(36, 36);

        Label previewNameLabel = new Label();
        previewNameLabel.getStyleClass().add("preview-group-name");

        HBox previewRow = new HBox(10, previewIconBox, previewNameLabel);
        previewRow.setAlignment(Pos.CENTER_LEFT);
        previewRow.getStyleClass().add("icon-preview-row");

        TextField nameField = new TextField(initialName == null ? "" : initialName);
        nameField.setPromptText(i18n.get("group.dialog.name.placeholder"));

        Label nameErrorLabel = new Label();
        nameErrorLabel.getStyleClass().add("error-label");
        nameErrorLabel.setVisible(false);
        nameErrorLabel.setManaged(false);

        Runnable refreshPreview = () -> {
            previewIconBox.getChildren().setAll(SvgIcons.createGroupIcon(selectedIcon[0], 18, iconStore));
            String liveName = editName ? nameField.getText().trim() : initialName;
            assert liveName != null;
            previewNameLabel.setText(liveName.isEmpty() ? i18n.get("group.dialog.name.placeholder") : liveName);
        };
        nameField.textProperty().addListener((obs, o, n) -> {
            refreshPreview.run();
            if (!n.isBlank()) {
                nameErrorLabel.setVisible(false);
                nameErrorLabel.setManaged(false);
            }
        });

        Map<String, Button> allIconButtons = new LinkedHashMap<>();
        Runnable syncSelectionHighlight = () -> {
            for (Map.Entry<String, Button> entry : allIconButtons.entrySet()) {
                boolean active = entry.getKey().equals(selectedIcon[0]);
                entry.getValue().getStyleClass().remove("icon-picker-tile-active");
                if (active) {
                    entry.getValue().getStyleClass().add("icon-picker-tile-active");
                }
            }
            refreshPreview.run();
        };

        Label builtinHeader = new Label(i18n.get("group.icon.builtin.label"));
        builtinHeader.getStyleClass().add("section-label");

        GridPane builtinGrid = new GridPane();
        builtinGrid.setHgap(8);
        builtinGrid.setVgap(8);
        int cols = 5;
        List<String> builtins = GroupIconStore.BUILTIN_ICONS;
        for (int i = 0; i < builtins.size(); i++) {
            String key = builtins.get(i);
            Button tile = createIconTile(key, i18n.get("group.icon.name." + key), iconStore, () -> {
                selectedIcon[0] = key;
                syncSelectionHighlight.run();
            });
            allIconButtons.put(key, tile);
            builtinGrid.add(tile, i % cols, i / cols);
        }

        Label customSectionLabel = new Label(i18n.get("group.icon.saved.label"));
        customSectionLabel.getStyleClass().add("section-label");
        FlowPane customIconsFlow = new FlowPane(8, 8);
        VBox customSectionBox = new VBox(6, customSectionLabel, customIconsFlow);

        Runnable rebuildCustomIcons = () -> {
            customIconsFlow.getChildren().clear();
            allIconButtons.entrySet().removeIf(e -> GroupIconStore.isCustomIcon(e.getKey()));
            List<String> customIcons = iconStore.listCustomIcons();
            boolean hasCustom = !customIcons.isEmpty();
            customSectionBox.setVisible(hasCustom);
            customSectionBox.setManaged(hasCustom);
            for (String ref : customIcons) {
                Button tile = createIconTile(ref, i18n.get("group.icon.custom.tooltip"), iconStore, () -> {
                    selectedIcon[0] = ref;
                    syncSelectionHighlight.run();
                });
                allIconButtons.put(ref, tile);
                customIconsFlow.getChildren().add(tile);
            }
            syncSelectionHighlight.run();
        };

        Label urlSectionLabel = new Label(i18n.get("group.icon.url.label"));
        urlSectionLabel.getStyleClass().add("section-label");

        TextField urlField = new TextField();
        urlField.setPromptText(i18n.get("group.icon.url.placeholder"));
        HBox.setHgrow(urlField, Priority.ALWAYS);

        Button downloadBtn = new Button(i18n.get("group.icon.url.download"));
        downloadBtn.getStyleClass().add("secondary-button");
        downloadBtn.setMinWidth(Region.USE_PREF_SIZE);

        ProgressIndicator downloadSpinner = new ProgressIndicator();
        downloadSpinner.setPrefSize(18, 18);
        downloadSpinner.setVisible(false);
        downloadSpinner.setManaged(false);

        Label downloadStatusLabel = new Label();
        downloadStatusLabel.setWrapText(true);
        downloadStatusLabel.setVisible(false);
        downloadStatusLabel.setManaged(false);

        Runnable triggerDownload = () -> {
            String rawUrl = urlField.getText() == null ? "" : urlField.getText().trim();
            if (rawUrl.isEmpty()) {
                showStatus(downloadStatusLabel, i18n.get("group.icon.url.error.invalid"), true);
                urlField.requestFocus();
                return;
            }
            downloadBtn.setDisable(true);
            urlField.setDisable(true);
            downloadSpinner.setVisible(true);
            downloadSpinner.setManaged(true);
            showStatus(downloadStatusLabel, i18n.get("group.icon.url.downloading"), false);

            Task<String> task = new Task<>() {
                @Override
                protected String call() throws Exception {
                    return iconStore.downloadFromUrl(rawUrl);
                }
            };

            task.setOnSucceeded(ev -> {
                downloadBtn.setDisable(false);
                urlField.setDisable(false);
                downloadSpinner.setVisible(false);
                downloadSpinner.setManaged(false);
                String downloadedRef = task.getValue();
                selectedIcon[0] = downloadedRef;
                rebuildCustomIcons.run();
                showStatus(downloadStatusLabel, i18n.get("group.icon.url.success"), false);
            });

            task.setOnFailed(ev -> {
                downloadBtn.setDisable(false);
                urlField.setDisable(false);
                downloadSpinner.setVisible(false);
                downloadSpinner.setManaged(false);
                Throwable cause = task.getException();
                String message = resolveDownloadError(cause, i18n);
                showStatus(downloadStatusLabel, message, true);
            });

            Thread worker = new Thread(task, "group-icon-download-worker");
            worker.setDaemon(true);
            worker.start();
        };

        downloadBtn.setOnAction(e -> triggerDownload.run());
        urlField.setOnAction(e -> triggerDownload.run());

        HBox urlRow = new HBox(8, urlField, downloadBtn, downloadSpinner);
        urlRow.setAlignment(Pos.CENTER_LEFT);

        VBox content = new VBox(12);
        content.setPadding(new Insets(14, 16, 10, 16));
        content.setPrefWidth(420);
        content.getChildren().add(previewRow);

        if (editName) {
            Label nameLabel = new Label(i18n.get("group.dialog.name.label"));
            nameLabel.getStyleClass().add("section-label");
            content.getChildren().add(new VBox(6, nameLabel, nameField, nameErrorLabel));
        }

        content.getChildren().addAll(
                new VBox(6, builtinHeader, builtinGrid),
                customSectionBox,
                new VBox(6, urlSectionLabel, urlRow, downloadStatusLabel)
        );

        rebuildCustomIcons.run();
        dialog.getDialogPane().setContent(content);

        Button okButton = (Button) dialog.getDialogPane().lookupButton(saveType);
        okButton.getStyleClass().add("primary-button");
        Button cancelButton = (Button) dialog.getDialogPane().lookupButton(cancelType);
        cancelButton.getStyleClass().add("secondary-button");

        if (editName) {
            okButton.addEventFilter(ActionEvent.ACTION, event -> {
                if (nameField.getText() == null || nameField.getText().trim().isEmpty()) {
                    nameErrorLabel.setText(i18n.get("group.dialog.name.required"));
                    nameErrorLabel.setVisible(true);
                    nameErrorLabel.setManaged(true);
                    nameField.requestFocus();
                    event.consume();
                }
            });
        }

        dialog.setResultConverter(btn -> {
            if (btn != saveType) {
                return null;
            }
            String finalName = editName ? nameField.getText().trim() : initialName;
            return new Result(finalName, selectedIcon[0]);
        });

        return dialog.showAndWait();
    }

    private static Button createIconTile(
            String iconRef,
            String accessibleName,
            GroupIconStore iconStore,
            Runnable onSelect
    ) {
        Button tile = new Button();
        tile.setGraphic(SvgIcons.createGroupIcon(iconRef, 18, iconStore));
        tile.setTooltip(new Tooltip(accessibleName));
        tile.setAccessibleText(accessibleName);
        tile.getStyleClass().add("icon-picker-tile");
        tile.setMinSize(44, 44);
        tile.setPrefSize(44, 44);
        tile.setMaxSize(44, 44);
        tile.setOnAction(e -> onSelect.run());
        return tile;
    }

    private static void showStatus(Label label, String text, boolean error) {
        label.setText(text);
        label.getStyleClass().removeAll("error-label", "muted-label");
        label.getStyleClass().add(error ? "error-label" : "muted-label");
        label.setVisible(true);
        label.setManaged(true);
    }

    private static String resolveDownloadError(Throwable cause, I18n i18n) {
        if (cause instanceof GroupIconStore.IconDownloadException ex) {
            return switch (ex.kind()) {
                case INVALID_URL -> i18n.get("group.icon.url.error.invalid");
                case BLOCKED_HOST -> i18n.get("group.icon.url.error.blocked");
                case TOO_LARGE -> i18n.get("group.icon.url.error.too_large");
                case UNSUPPORTED_FORMAT -> i18n.get("group.icon.url.error.format");
                case HTTP_ERROR -> i18n.get("group.icon.url.error.http", ex.getMessage());
                case NETWORK_ERROR -> i18n.get("group.icon.url.error.network");
            };
        }
        return i18n.get("group.icon.url.error.network");
    }

    record Result(String name, String iconRef) {
    }
}
