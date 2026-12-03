package com.passhouse.ui;

import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Window;
import javafx.util.StringConverter;

import java.util.Locale;

/**
 * Modal application settings dialog for theme and UI language preferences.
 * Changes apply immediately and re-theme/re-translate both the app and the open dialog.
 */
final class SettingsDialog {

    private SettingsDialog() {
    }

    static void show(Window owner, I18n i18n, ThemeManager themeManager) {
        Dialog<Void> dialog = createDialog(owner, i18n, themeManager);
        dialog.showAndWait();
    }

    static Dialog<Void> createDialog(Window owner, I18n i18n, ThemeManager themeManager) {
        Dialog<Void> dialog = new Dialog<>();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        themeManager.applyToDialog(dialog);

        ButtonType closeType = new ButtonType(i18n.get("settings.close"), ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().setAll(closeType);
        Button closeButton = (Button) dialog.getDialogPane().lookupButton(closeType);
        closeButton.getStyleClass().add("primary-button");
        // Keep width driven by current localized text instead of ButtonBar's frozen uniform prefWidth.
        ButtonBar.setButtonUniformSize(closeButton, false);
        closeButton.setPrefWidth(Region.USE_COMPUTED_SIZE);

        Label themeLabel = new Label();
        themeLabel.getStyleClass().add("section-label");

        ToggleGroup themeGroup = new ToggleGroup();
        ToggleButton lightButton = createThemeOption("sun", ThemeManager.Theme.LIGHT, themeGroup);
        ToggleButton darkButton = createThemeOption("moon", ThemeManager.Theme.DARK, themeGroup);

        HBox themeRow = new HBox(8, lightButton, darkButton);
        themeRow.setAlignment(Pos.CENTER_LEFT);

        Label languageLabel = new Label();
        languageLabel.getStyleClass().add("section-label");

        ComboBox<Locale> languageBox = new ComboBox<>(FXCollections.observableArrayList(i18n.supportedLocales()));
        languageBox.setMaxWidth(Double.MAX_VALUE);
        languageBox.setConverter(new StringConverter<>() {
            @Override
            public String toString(Locale locale) {
                return locale == null ? "" : I18n.nativeDisplayName(locale);
            }

            @Override
            public Locale fromString(String s) {
                return null;
            }
        });
        languageBox.setValue(i18n.locale());

        themeGroup.selectToggle(themeManager.isDark() ? darkButton : lightButton);
        themeGroup.selectedToggleProperty().addListener((obs, oldToggle, newToggle) -> {
            if (newToggle == null) {
                if (oldToggle != null) {
                    themeGroup.selectToggle(oldToggle);
                }
                return;
            }
            themeManager.setTheme((ThemeManager.Theme) newToggle.getUserData());
        });

        languageBox.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) {
                i18n.setLocale(newVal);
            }
        });

        VBox content = new VBox(
                14,
                new VBox(6, themeLabel, themeRow),
                new VBox(6, languageLabel, languageBox)
        );
        content.setPadding(new Insets(16, 18, 12, 18));
        content.setPrefWidth(340);
        dialog.getDialogPane().setContent(content);

        Runnable syncTexts = () -> {
            dialog.setTitle(i18n.get("settings.title"));
            themeLabel.setText(i18n.get("settings.theme.label"));
            lightButton.setText(i18n.get("settings.theme.light"));
            darkButton.setText(i18n.get("settings.theme.dark"));
            languageLabel.setText(i18n.get("settings.language.label"));
            languageBox.setAccessibleText(i18n.get("settings.language.label"));
            closeButton.setText(i18n.get("settings.close"));
            if (!i18n.locale().equals(languageBox.getValue())) {
                languageBox.setValue(i18n.locale());
            }
        };

        Runnable syncTheme = () -> {
            themeManager.applyTo(dialog.getDialogPane());
            ToggleButton target = themeManager.isDark() ? darkButton : lightButton;
            if (themeGroup.getSelectedToggle() != target) {
                themeGroup.selectToggle(target);
            }
        };

        syncTexts.run();
        i18n.addListener(syncTexts);
        themeManager.addListener(syncTheme);
        dialog.setOnHidden(e -> {
            i18n.removeListener(syncTexts);
            themeManager.removeListener(syncTheme);
        });

        return dialog;
    }

    private static ToggleButton createThemeOption(String iconName, ThemeManager.Theme theme, ToggleGroup group) {
        ToggleButton btn = new ToggleButton();
        btn.setGraphic(SvgIcons.createUi(iconName, 15));
        btn.setGraphicTextGap(8);
        btn.setToggleGroup(group);
        btn.setUserData(theme);
        btn.setMaxWidth(Double.MAX_VALUE);
        btn.getStyleClass().add("theme-option-button");
        HBox.setHgrow(btn, Priority.ALWAYS);
        return btn;
    }
}
