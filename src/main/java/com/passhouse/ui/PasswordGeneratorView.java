package com.passhouse.ui;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.audit.PasswordAuditService.BreachResult;
import com.passhouse.audit.PasswordAuditService.BreachState;
import com.passhouse.audit.PasswordStrengthAnalyzer;
import com.passhouse.audit.PasswordStrengthAnalyzer.StrengthReport;
import com.passhouse.crypto.PasswordGenerator;
import com.passhouse.crypto.PasswordGenerator.PassphraseOptions;
import com.passhouse.crypto.PasswordGenerator.PassphraseSeparator;
import com.passhouse.crypto.PasswordGenerator.PasswordOptions;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.*;
import javafx.stage.Window;
import javafx.util.StringConverter;

import java.text.NumberFormat;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Standalone Password Generator application mode supporting configurable character
 * passwords with a single deduplicated equal-weight alphabet field, EFF-wordlist
 * passphrases, live local strength/entropy analysis, and privacy-preserving
 * Have I Been Pwned k-Anonymity breach checks.
 */
public final class PasswordGeneratorView extends BorderPane {

    private static final int CLIPBOARD_CLEAR_SECONDS = 30;
    private static final int LENGTH_SLIDER_MAX = 128;
    private static final int WORDS_SLIDER_MAX = 20;

    private final I18n i18n;
    private final ThemeManager themeManager;
    private final PasswordAuditService auditService;
    private final boolean returningToVault;
    private final Runnable onBack;
    private final Consumer<String> onUsePassword;
    private final Runnable i18nListener;

    private final ScheduledExecutorService clipboardScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "generator-clipboard-clear-worker");
        t.setDaemon(true);
        return t;
    });

    // Top bar
    private final Button backButton = new Button();
    private final Label titleLabel = new Label();
    private final Button settingsButton = new Button();

    // Mode switch
    private final ToggleGroup modeToggleGroup = new ToggleGroup();
    private final ToggleButton charactersModeButton = new ToggleButton();
    private final ToggleButton passphraseModeButton = new ToggleButton();

    // Output & strength card (also accepts manual user password input for checking)
    private final Label outputSectionLabel = new Label();
    private final TextField outputField = new TextField();
    private final Button regenerateButton = new Button();
    private final Button copyButton = new Button();
    private final Button usePasswordButton = new Button();
    private final ProgressBar strengthBar = new ProgressBar(0);
    private final Label strengthBadge = new Label();
    private final Label metricsLabel = new Label();
    private final Label issuesLabel = new Label();

    // Online HIBP security check card
    private final Label securityTitleLabel = new Label();
    private final Button checkSecurityButton = new Button();
    private final ProgressIndicator checkSpinner = new ProgressIndicator();
    private final Label breachBadge = new Label();
    private final Label breachDetailLabel = new Label();
    private final CheckBox autoCheckBox = new CheckBox();
    private final Label privacyNoteLabel = new Label();

    // Character password options
    private final VBox charactersOptionsBox = new VBox(12);
    private final Label lengthTitleLabel = new Label();
    private final Slider lengthSlider = new Slider(PasswordGenerator.MIN_LENGTH, LENGTH_SLIDER_MAX, PasswordGenerator.DEFAULT_LENGTH);
    private final Spinner<Integer> lengthSpinner = new Spinner<>(
            PasswordGenerator.MIN_LENGTH, PasswordGenerator.MAX_LENGTH, PasswordGenerator.DEFAULT_LENGTH);
    private final Label charTypesTitleLabel = new Label();
    private final CheckBox upperCheck = new CheckBox();
    private final CheckBox lowerCheck = new CheckBox();
    private final CheckBox digitsCheck = new CheckBox();
    private final CheckBox specialCheck = new CheckBox();
    private final CheckBox excludeAmbiguousCheck = new CheckBox();
    private final Label allowedCharsLabel = new Label();
    private final Label allowedCharsCountLabel = new Label();
    private final TextField allowedCharsField = new TextField();
    private final Label optionsErrorLabel = new Label();

    // Passphrase options
    private final VBox passphraseOptionsBox = new VBox(12);
    private final Label wordsTitleLabel = new Label();
    private final Slider wordsSlider = new Slider(PasswordGenerator.MIN_WORDS, WORDS_SLIDER_MAX, PasswordGenerator.DEFAULT_WORDS);
    private final Spinner<Integer> wordsSpinner = new Spinner<>(
            PasswordGenerator.MIN_WORDS, PasswordGenerator.MAX_WORDS, PasswordGenerator.DEFAULT_WORDS);
    private final Label separatorLabel = new Label();
    private final ComboBox<PassphraseSeparator> separatorBox = new ComboBox<>(
            FXCollections.observableArrayList(PassphraseSeparator.values()));
    private final CheckBox capitalizeCheck = new CheckBox();
    private final CheckBox includeNumberCheck = new CheckBox();
    private final Label wordlistInfoLabel = new Label();

    // Status bar
    private final Label statusLabel = new Label();
    private final Label summaryLabel = new Label();

    private ScheduledFuture<?> pendingClipboardClear;
    private Task<BreachResult> activeCheckTask;
    private long checkGeneration;
    private BreachResult lastBreachResult = BreachResult.notChecked();
    private PassphraseOptions activePassphraseOptions;
    private int activeAlphabetSize;
    private boolean userEdited;
    private boolean syncingControls;
    private boolean updatingOutputProgrammatically;
    private volatile boolean disposed;

    public PasswordGeneratorView(
            I18n i18n,
            ThemeManager themeManager,
            PasswordAuditService auditService,
            boolean returningToVault,
            Runnable onBack,
            Consumer<String> onUsePassword
    ) {
        this.i18n = i18n;
        this.themeManager = themeManager;
        this.auditService = auditService != null ? auditService : new PasswordAuditService();
        this.returningToVault = returningToVault;
        this.onBack = onBack;
        this.onUsePassword = onUsePassword;

        getStyleClass().add("generator-shell");

        setTop(buildTopBar());
        setCenter(buildBody());
        setBottom(buildStatusBar());

        this.i18nListener = this::refreshTexts;
        i18n.addListener(i18nListener);

        refreshTexts();
        generateNow(false);
    }

    private static void syncSinglePresetCheck(CheckBox cb, String classChars, String alphabet, boolean excludeAmbiguous) {
        String expected = excludeAmbiguous
                ? PasswordGenerator.filterOut(classChars, PasswordGenerator.AMBIGUOUS)
                : classChars;
        boolean hasAny = containsAny(alphabet, classChars);
        boolean hasAllExpected = !expected.isEmpty() && containsAll(alphabet, expected);
        if (hasAllExpected) {
            cb.setIndeterminate(false);
            cb.setSelected(true);
        } else if (hasAny) {
            cb.setSelected(false);
            cb.setIndeterminate(true);
        } else {
            cb.setIndeterminate(false);
            cb.setSelected(false);
        }
    }

    private static boolean containsAny(String haystack, String needles) {
        for (int i = 0; i < needles.length(); i++) {
            if (haystack.indexOf(needles.charAt(i)) >= 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAll(String haystack, String needles) {
        for (int i = 0; i < needles.length(); i++) {
            if (haystack.indexOf(needles.charAt(i)) < 0) {
                return false;
            }
        }
        return true;
    }

    private static void installUniqueCharsFormatter(TextField field) {
        field.setTextFormatter(new TextFormatter<String>(change -> {
            if (!change.isContentChange()) {
                return change;
            }
            String inserted = change.getText();
            if (inserted == null || inserted.isEmpty()) {
                return change;
            }
            String current = change.getControlText();
            int start = change.getRangeStart();
            int end = change.getRangeEnd();
            String kept = current.substring(0, start) + current.substring(end);

            StringBuilder filtered = new StringBuilder(inserted.length());
            for (int i = 0; i < inserted.length(); i++) {
                char ch = inserted.charAt(i);
                if (ch == '\r' || ch == '\n' || ch == '\0') {
                    continue;
                }
                if (kept.indexOf(ch) < 0 && filtered.indexOf(String.valueOf(ch)) < 0) {
                    filtered.append(ch);
                }
            }
            if (filtered.isEmpty() && start == end) {
                return null;
            }
            change.setText(filtered.toString());
            return change;
        }));
    }

    private static void configureIntegerSpinnerCommit(Spinner<Integer> spinner, int min, int max) {
        TextFormatter<Integer> formatter = new TextFormatter<>(
                spinner.getValueFactory().getConverter(),
                spinner.getValue(),
                change -> {
                    String next = change.getControlNewText();
                    if (next.isEmpty() || next.matches("\\d{1,4}")) {
                        return change;
                    }
                    return null;
                }
        );
        spinner.getEditor().setTextFormatter(formatter);
        Runnable commit = () -> {
            String raw = spinner.getEditor().getText();
            if (raw == null || raw.isBlank()) {
                spinner.getEditor().setText(String.valueOf(spinner.getValue()));
                return;
            }
            try {
                int parsed = Integer.parseInt(raw.trim());
                int clamped = Math.clamp(parsed, min, max);
                spinner.getValueFactory().setValue(clamped);
                spinner.getEditor().setText(String.valueOf(clamped));
            } catch (NumberFormatException ignored) {
                spinner.getEditor().setText(String.valueOf(spinner.getValue()));
            }
        };
        spinner.getEditor().setOnAction(e -> commit.run());
        spinner.focusedProperty().addListener((obs, wasFocused, isFocused) -> {
            if (!isFocused) {
                commit.run();
            }
        });
    }

    public void dispose() {
        if (disposed) {
            return;
        }
        disposed = true;
        cancelActiveCheck();
        i18n.removeListener(i18nListener);
        clipboardScheduler.shutdownNow();
    }

    public String currentPassword() {
        return outputField.getText() == null ? "" : outputField.getText();
    }

    private HBox buildTopBar() {
        backButton.setGraphic(SvgIcons.createUi(returningToVault ? "database" : "lock-closed", 14));
        backButton.setGraphicTextGap(6);
        backButton.getStyleClass().addAll("secondary-button", "generator-back-btn");
        backButton.setMinWidth(Region.USE_PREF_SIZE);
        backButton.setOnAction(e -> {
            if (onBack != null) {
                onBack.run();
            }
        });

        StackPane iconBadge = new StackPane(SvgIcons.createUi("bolt", 16));
        iconBadge.getStyleClass().add("generator-title-badge");
        iconBadge.setMinSize(34, 34);
        iconBadge.setPrefSize(34, 34);
        iconBadge.setMaxSize(34, 34);

        titleLabel.getStyleClass().add("active-group-title");

        HBox titleGroup = new HBox(10, iconBadge, titleLabel);
        titleGroup.setAlignment(Pos.CENTER_LEFT);

        settingsButton.setGraphic(SvgIcons.createUi("cog", 15));
        settingsButton.getStyleClass().addAll("icon-only-button", "settings-button");
        settingsButton.setOnAction(e -> SettingsDialog.show(window(), i18n, themeManager));

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox bar = new HBox(12, backButton, titleGroup, spacer, settingsButton);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("top-bar");
        return bar;
    }

    private ScrollPane buildBody() {
        charactersModeButton.setToggleGroup(modeToggleGroup);
        charactersModeButton.setSelected(true);
        charactersModeButton.setMaxWidth(Double.MAX_VALUE);
        charactersModeButton.getStyleClass().addAll("theme-option-button", "generator-mode-chars");
        HBox.setHgrow(charactersModeButton, Priority.ALWAYS);

        passphraseModeButton.setToggleGroup(modeToggleGroup);
        passphraseModeButton.setMaxWidth(Double.MAX_VALUE);
        passphraseModeButton.getStyleClass().addAll("theme-option-button", "generator-mode-phrase");
        HBox.setHgrow(passphraseModeButton, Priority.ALWAYS);

        modeToggleGroup.selectedToggleProperty().addListener((obs, oldToggle, newToggle) -> {
            if (newToggle == null) {
                if (oldToggle != null) {
                    modeToggleGroup.selectToggle(oldToggle);
                }
                return;
            }
            updateModeVisibility();
            generateNow(true);
        });

        HBox modeBar = new HBox(8, charactersModeButton, passphraseModeButton);
        modeBar.setAlignment(Pos.CENTER_LEFT);

        VBox outputCard = buildOutputCard();
        VBox securityCard = buildSecurityCheckCard();
        VBox optionsCard = buildOptionsCard();

        VBox container = new VBox(14, modeBar, outputCard, securityCard, optionsCard);
        container.setMaxWidth(780);
        container.setFillWidth(true);

        StackPane centered = new StackPane(container);
        centered.setAlignment(Pos.TOP_CENTER);
        centered.setPadding(new Insets(18, 22, 22, 22));
        centered.getStyleClass().add("generator-content");

        ScrollPane scroll = new ScrollPane(centered);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.getStyleClass().add("generator-scroll");
        return scroll;
    }

    private VBox buildOutputCard() {
        outputSectionLabel.getStyleClass().add("section-label");

        outputField.getStyleClass().addAll("mono-text", "generator-output-field");
        outputField.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(outputField, Priority.ALWAYS);
        outputField.setOnAction(e -> triggerBreachCheck());
        outputField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (!updatingOutputProgrammatically) {
                activePassphraseOptions = null;
                activeAlphabetSize = 0;
                userEdited = true;
            }
            cancelActiveCheck();
            lastBreachResult = BreachResult.notChecked();
            updateBreachUi(false);
            updateStrengthUi();
            updateActionButtonsState();
        });

        regenerateButton.setGraphic(SvgIcons.createUi("bolt", 14));
        regenerateButton.setGraphicTextGap(6);
        regenerateButton.getStyleClass().addAll("primary-button", "generator-regenerate-btn");
        regenerateButton.setMinWidth(Region.USE_PREF_SIZE);
        regenerateButton.setOnAction(e -> generateNow(true));

        copyButton.setGraphic(SvgIcons.create("key", 14));
        copyButton.setGraphicTextGap(6);
        copyButton.getStyleClass().addAll("secondary-button", "generator-copy-btn");
        copyButton.setMinWidth(Region.USE_PREF_SIZE);
        copyButton.setOnAction(e -> handleCopyPassword());

        usePasswordButton.getStyleClass().addAll("primary-button", "generator-use-btn");
        usePasswordButton.setMinWidth(Region.USE_PREF_SIZE);
        boolean hasApply = onUsePassword != null;
        usePasswordButton.setVisible(hasApply);
        usePasswordButton.setManaged(hasApply);
        usePasswordButton.setOnAction(e -> {
            String pwd = currentPassword();
            if (!pwd.isEmpty() && onUsePassword != null) {
                onUsePassword.accept(pwd);
            }
        });

        HBox outputRow = new HBox(8, outputField, regenerateButton, copyButton, usePasswordButton);
        outputRow.setAlignment(Pos.CENTER_LEFT);

        strengthBar.setMaxWidth(Double.MAX_VALUE);
        strengthBar.getStyleClass().add("strength-bar");

        strengthBadge.getStyleClass().addAll("status-badge", "generator-strength-badge");
        metricsLabel.getStyleClass().add("muted-label");
        Region metricsSpacer = new Region();
        HBox.setHgrow(metricsSpacer, Priority.ALWAYS);

        HBox strengthRow = new HBox(10, strengthBadge, metricsSpacer, metricsLabel);
        strengthRow.setAlignment(Pos.CENTER_LEFT);

        issuesLabel.getStyleClass().add("warning-label");
        issuesLabel.setWrapText(true);
        issuesLabel.setVisible(false);
        issuesLabel.setManaged(false);

        VBox card = new VBox(10, outputSectionLabel, outputRow, strengthBar, strengthRow, issuesLabel);
        card.getStyleClass().add("generator-card");
        return card;
    }

    private VBox buildSecurityCheckCard() {
        securityTitleLabel.getStyleClass().add("section-label");

        checkSecurityButton.setGraphic(SvgIcons.createUi("shield", 14));
        checkSecurityButton.setGraphicTextGap(6);
        checkSecurityButton.getStyleClass().addAll("secondary-button", "generator-check-btn");
        checkSecurityButton.setMinWidth(Region.USE_PREF_SIZE);
        checkSecurityButton.setOnAction(e -> triggerBreachCheck());

        checkSpinner.setPrefSize(18, 18);
        checkSpinner.setMinSize(18, 18);
        checkSpinner.setMaxSize(18, 18);
        checkSpinner.setVisible(false);
        checkSpinner.setManaged(false);

        breachBadge.getStyleClass().addAll("status-badge", "status-badge-muted", "generator-breach-badge");
        breachDetailLabel.getStyleClass().add("muted-label");
        breachDetailLabel.setWrapText(true);
        HBox.setHgrow(breachDetailLabel, Priority.ALWAYS);

        HBox checkRow = new HBox(10, checkSecurityButton, checkSpinner, breachBadge, breachDetailLabel);
        checkRow.setAlignment(Pos.CENTER_LEFT);

        autoCheckBox.setSelected(false);
        autoCheckBox.selectedProperty().addListener((obs, oldVal, newVal) -> {
            if (Boolean.TRUE.equals(newVal) && !currentPassword().isEmpty() && !lastBreachResult.isDefinitive()) {
                triggerBreachCheck();
            }
        });

        privacyNoteLabel.getStyleClass().add("muted-label");
        privacyNoteLabel.setWrapText(true);

        VBox card = new VBox(9, securityTitleLabel, checkRow, autoCheckBox, privacyNoteLabel);
        card.getStyleClass().add("generator-card");
        return card;
    }

    private VBox buildOptionsCard() {
        buildCharactersOptionsPane();
        buildPassphraseOptionsPane();

        StackPane optionsStack = new StackPane(charactersOptionsBox, passphraseOptionsBox);
        optionsStack.setAlignment(Pos.TOP_LEFT);
        updateModeVisibility();

        VBox card = new VBox(10, optionsStack);
        card.getStyleClass().add("generator-card");
        return card;
    }

    private void buildCharactersOptionsPane() {
        lengthTitleLabel.getStyleClass().add("section-label");

        lengthSlider.setMajorTickUnit(16);
        lengthSlider.setMinorTickCount(3);
        lengthSlider.setBlockIncrement(1);
        lengthSlider.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(lengthSlider, Priority.ALWAYS);

        lengthSpinner.setEditable(true);
        lengthSpinner.setPrefWidth(92);
        configureIntegerSpinnerCommit(lengthSpinner, PasswordGenerator.MIN_LENGTH, PasswordGenerator.MAX_LENGTH);

        lengthSlider.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (syncingControls) {
                return;
            }
            int rounded = Math.clamp((int) Math.round(newVal.doubleValue()), PasswordGenerator.MIN_LENGTH, LENGTH_SLIDER_MAX);
            syncingControls = true;
            try {
                if (lengthSpinner.getValue() != rounded) {
                    lengthSpinner.getValueFactory().setValue(rounded);
                }
            } finally {
                syncingControls = false;
            }
            generateNow(true);
        });

        lengthSpinner.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (syncingControls || newVal == null) {
                return;
            }
            syncingControls = true;
            try {
                int sliderVal = Math.clamp(newVal, PasswordGenerator.MIN_LENGTH, LENGTH_SLIDER_MAX);
                lengthSlider.setValue(sliderVal);
            } finally {
                syncingControls = false;
            }
            generateNow(true);
        });

        HBox lengthRow = new HBox(12, lengthSlider, lengthSpinner);
        lengthRow.setAlignment(Pos.CENTER_LEFT);

        charTypesTitleLabel.getStyleClass().add("section-label");

        upperCheck.setAllowIndeterminate(false);
        lowerCheck.setAllowIndeterminate(false);
        digitsCheck.setAllowIndeterminate(false);
        specialCheck.setAllowIndeterminate(false);

        upperCheck.setSelected(true);
        lowerCheck.setSelected(true);
        digitsCheck.setSelected(true);
        specialCheck.setSelected(true);
        excludeAmbiguousCheck.setSelected(false);

        upperCheck.setOnAction(e -> togglePresetClass(upperCheck, PasswordGenerator.UPPERCASE));
        lowerCheck.setOnAction(e -> togglePresetClass(lowerCheck, PasswordGenerator.LOWERCASE));
        digitsCheck.setOnAction(e -> togglePresetClass(digitsCheck, PasswordGenerator.DIGITS));
        specialCheck.setOnAction(e -> togglePresetClass(specialCheck, PasswordGenerator.SPECIAL));
        excludeAmbiguousCheck.setOnAction(e -> handleToggleExcludeAmbiguous());

        GridPane charTypesGrid = new GridPane();
        charTypesGrid.setHgap(20);
        charTypesGrid.setVgap(8);
        ColumnConstraints col1 = new ColumnConstraints();
        col1.setPercentWidth(50);
        ColumnConstraints col2 = new ColumnConstraints();
        col2.setPercentWidth(50);
        charTypesGrid.getColumnConstraints().addAll(col1, col2);
        charTypesGrid.add(upperCheck, 0, 0);
        charTypesGrid.add(lowerCheck, 1, 0);
        charTypesGrid.add(digitsCheck, 0, 1);
        charTypesGrid.add(specialCheck, 1, 1);

        allowedCharsLabel.getStyleClass().add("section-label");
        allowedCharsCountLabel.getStyleClass().add("muted-label");
        Region alphabetHeaderSpacer = new Region();
        HBox.setHgrow(alphabetHeaderSpacer, Priority.ALWAYS);
        HBox alphabetHeaderRow = new HBox(8, allowedCharsLabel, alphabetHeaderSpacer, allowedCharsCountLabel);
        alphabetHeaderRow.setAlignment(Pos.CENTER_LEFT);

        allowedCharsField.getStyleClass().addAll("mono-text", "generator-alphabet-field");
        allowedCharsField.setMaxWidth(Double.MAX_VALUE);
        installUniqueCharsFormatter(allowedCharsField);
        setAllowedCharsProgrammatically(PasswordGenerator.buildAlphabet(true, true, true, true, false));
        allowedCharsField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (syncingControls) {
                return;
            }
            String alphabet = newVal == null ? "" : newVal;
            syncPresetCheckboxesFromAlphabet(alphabet);
            updateAllowedCharsCountLabel();
            generateNow(true);
        });

        optionsErrorLabel.getStyleClass().add("error-label");
        optionsErrorLabel.setWrapText(true);
        optionsErrorLabel.setVisible(false);
        optionsErrorLabel.setManaged(false);

        charactersOptionsBox.getChildren().setAll(
                new VBox(6, lengthTitleLabel, lengthRow),
                new VBox(8, charTypesTitleLabel, charTypesGrid),
                excludeAmbiguousCheck,
                new VBox(6, alphabetHeaderRow, allowedCharsField),
                optionsErrorLabel
        );
    }

    private void buildPassphraseOptionsPane() {
        wordsTitleLabel.getStyleClass().add("section-label");

        wordsSlider.setMajorTickUnit(4);
        wordsSlider.setMinorTickCount(3);
        wordsSlider.setBlockIncrement(1);
        wordsSlider.setSnapToTicks(false);
        wordsSlider.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(wordsSlider, Priority.ALWAYS);

        wordsSpinner.setEditable(true);
        wordsSpinner.setPrefWidth(92);
        configureIntegerSpinnerCommit(wordsSpinner, PasswordGenerator.MIN_WORDS, PasswordGenerator.MAX_WORDS);

        wordsSlider.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (syncingControls) {
                return;
            }
            int rounded = Math.clamp((int) Math.round(newVal.doubleValue()), PasswordGenerator.MIN_WORDS, WORDS_SLIDER_MAX);
            syncingControls = true;
            try {
                if (wordsSpinner.getValue() != rounded) {
                    wordsSpinner.getValueFactory().setValue(rounded);
                }
            } finally {
                syncingControls = false;
            }
            generateNow(true);
        });

        wordsSpinner.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (syncingControls || newVal == null) {
                return;
            }
            syncingControls = true;
            try {
                int sliderVal = Math.clamp(newVal, PasswordGenerator.MIN_WORDS, WORDS_SLIDER_MAX);
                wordsSlider.setValue(sliderVal);
            } finally {
                syncingControls = false;
            }
            generateNow(true);
        });

        HBox wordsRow = new HBox(12, wordsSlider, wordsSpinner);
        wordsRow.setAlignment(Pos.CENTER_LEFT);

        separatorLabel.getStyleClass().add("section-label");
        separatorBox.setValue(PassphraseSeparator.HYPHEN);
        separatorBox.setPrefWidth(220);
        separatorBox.setConverter(new StringConverter<>() {
            @Override
            public String toString(PassphraseSeparator sep) {
                return sep == null ? "" : separatorDisplayName(sep);
            }

            @Override
            public PassphraseSeparator fromString(String string) {
                return null;
            }
        });
        separatorBox.valueProperty().addListener((obs, o, n) -> {
            if (!syncingControls && n != null) {
                generateNow(true);
            }
        });

        capitalizeCheck.setSelected(false);
        includeNumberCheck.setSelected(false);
        capitalizeCheck.selectedProperty().addListener((obs, o, n) -> generateNow(true));
        includeNumberCheck.selectedProperty().addListener((obs, o, n) -> generateNow(true));

        wordlistInfoLabel.getStyleClass().add("muted-label");
        wordlistInfoLabel.setWrapText(true);

        passphraseOptionsBox.getChildren().setAll(
                new VBox(6, wordsTitleLabel, wordsRow),
                new VBox(6, separatorLabel, separatorBox),
                new VBox(8, capitalizeCheck, includeNumberCheck),
                wordlistInfoLabel
        );
    }

    private HBox buildStatusBar() {
        statusLabel.getStyleClass().add("muted-label");
        summaryLabel.getStyleClass().add("muted-label");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox bar = new HBox(10, statusLabel, spacer, summaryLabel);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("status-bar");
        return bar;
    }

    private void togglePresetClass(CheckBox checkBox, String classChars) {
        if (syncingControls) {
            return;
        }
        String current = allowedCharsField.getText();
        String updated;
        if (checkBox.isSelected()) {
            String toAdd = excludeAmbiguousCheck.isSelected()
                    ? PasswordGenerator.filterOut(classChars, PasswordGenerator.AMBIGUOUS)
                    : classChars;
            updated = PasswordGenerator.mergeUnique(current, toAdd);
        } else {
            updated = PasswordGenerator.filterOut(current, classChars);
        }
        setAllowedCharsProgrammatically(updated);
        syncPresetCheckboxesFromAlphabet(updated);
        updateAllowedCharsCountLabel();
        generateNow(true);
    }

    private void handleToggleExcludeAmbiguous() {
        if (syncingControls) {
            return;
        }
        String current = allowedCharsField.getText();
        String updated;
        if (excludeAmbiguousCheck.isSelected()) {
            updated = PasswordGenerator.filterOut(current, PasswordGenerator.AMBIGUOUS);
        } else {
            StringBuilder restore = new StringBuilder();
            if (upperCheck.isSelected()) {
                restore.append(PasswordGenerator.UPPERCASE);
            }
            if (lowerCheck.isSelected()) {
                restore.append(PasswordGenerator.LOWERCASE);
            }
            if (digitsCheck.isSelected()) {
                restore.append(PasswordGenerator.DIGITS);
            }
            if (specialCheck.isSelected()) {
                restore.append(PasswordGenerator.SPECIAL);
            }
            updated = PasswordGenerator.mergeUnique(current, restore.toString());
        }
        setAllowedCharsProgrammatically(updated);
        syncPresetCheckboxesFromAlphabet(updated);
        updateAllowedCharsCountLabel();
        generateNow(true);
    }

    private void setAllowedCharsProgrammatically(String alphabet) {
        boolean prev = syncingControls;
        syncingControls = true;
        try {
            allowedCharsField.setText(PasswordGenerator.deduplicateChars(alphabet));
        } finally {
            syncingControls = prev;
        }
    }

    private void syncPresetCheckboxesFromAlphabet(String alphabet) {
        boolean prev = syncingControls;
        syncingControls = true;
        try {
            if (containsAny(alphabet, PasswordGenerator.AMBIGUOUS)) {
                excludeAmbiguousCheck.setSelected(false);
            }
            boolean excludeAmbiguous = excludeAmbiguousCheck.isSelected();
            syncSinglePresetCheck(upperCheck, PasswordGenerator.UPPERCASE, alphabet, excludeAmbiguous);
            syncSinglePresetCheck(lowerCheck, PasswordGenerator.LOWERCASE, alphabet, excludeAmbiguous);
            syncSinglePresetCheck(digitsCheck, PasswordGenerator.DIGITS, alphabet, excludeAmbiguous);
            syncSinglePresetCheck(specialCheck, PasswordGenerator.SPECIAL, alphabet, excludeAmbiguous);
        } finally {
            syncingControls = prev;
        }
    }

    private void updateModeVisibility() {
        boolean isChars = isCharacterMode();
        charactersOptionsBox.setVisible(isChars);
        charactersOptionsBox.setManaged(isChars);
        passphraseOptionsBox.setVisible(!isChars);
        passphraseOptionsBox.setManaged(!isChars);
    }

    private boolean isCharacterMode() {
        return modeToggleGroup.getSelectedToggle() != passphraseModeButton;
    }

    private void refreshTexts() {
        backButton.setText(i18n.get(returningToVault ? "generator.action.back_vault" : "generator.action.back_unlock"));
        titleLabel.setText(i18n.get("generator.title"));
        String settingsTip = i18n.get("settings.button.tooltip");
        settingsButton.setTooltip(new Tooltip(settingsTip));
        settingsButton.setAccessibleText(settingsTip);

        charactersModeButton.setText(i18n.get("generator.mode.characters"));
        passphraseModeButton.setText(i18n.get("generator.mode.passphrase"));

        outputSectionLabel.setText(i18n.get("generator.output.label"));
        outputField.setPromptText(i18n.get("generator.output.placeholder"));
        regenerateButton.setText(i18n.get("generator.action.regenerate"));
        copyButton.setText(i18n.get("generator.action.copy"));
        copyButton.setTooltip(new Tooltip(i18n.get("table.action.copy_pass.tooltip")));
        usePasswordButton.setText(i18n.get("generator.action.use"));

        securityTitleLabel.setText(i18n.get("generator.security.title"));
        checkSecurityButton.setText(i18n.get("generator.security.check"));
        autoCheckBox.setText(i18n.get("generator.security.auto_check"));
        privacyNoteLabel.setText(i18n.get("audit.privacy.note"));

        lengthTitleLabel.setText(i18n.get("generator.option.length"));
        charTypesTitleLabel.setText(i18n.get("generator.option.char_types"));
        upperCheck.setText(i18n.get("generator.option.upper"));
        lowerCheck.setText(i18n.get("generator.option.lower"));
        digitsCheck.setText(i18n.get("generator.option.digits"));
        specialCheck.setText(i18n.get("generator.option.special"));
        excludeAmbiguousCheck.setText(i18n.get("generator.option.exclude_ambiguous"));
        allowedCharsLabel.setText(i18n.get("generator.option.allowed_chars"));
        allowedCharsField.setPromptText(i18n.get("generator.option.allowed_chars.placeholder"));
        updateAllowedCharsCountLabel();

        wordsTitleLabel.setText(i18n.get("generator.option.words"));
        separatorLabel.setText(i18n.get("generator.option.separator"));
        capitalizeCheck.setText(i18n.get("generator.option.capitalize"));
        includeNumberCheck.setText(i18n.get("generator.option.include_number"));
        wordlistInfoLabel.setText(i18n.get("generator.option.wordlist_info",
                NumberFormat.getIntegerInstance(i18n.locale()).format(PasswordGenerator.effWordlist().size())));

        syncingControls = true;
        try {
            PassphraseSeparator selectedSep = separatorBox.getValue();
            separatorBox.setItems(FXCollections.observableArrayList(PassphraseSeparator.values()));
            separatorBox.setValue(selectedSep != null ? selectedSep : PassphraseSeparator.HYPHEN);
        } finally {
            syncingControls = false;
        }

        updateStrengthUi();
        updateBreachUi(activeCheckTask != null && activeCheckTask.isRunning());
        updateSummaryLabel();
        if (statusLabel.getText() == null || statusLabel.getText().isEmpty()) {
            statusLabel.setText(i18n.get("status.ready"));
        }
    }

    private void updateAllowedCharsCountLabel() {
        String text = allowedCharsField.getText();
        int count = text == null ? 0 : text.length();
        allowedCharsCountLabel.setText(i18n.get("generator.option.allowed_chars.count", count));
    }

    private String separatorDisplayName(PassphraseSeparator sep) {
        return switch (sep) {
            case HYPHEN -> i18n.get("generator.separator.hyphen");
            case UNDERSCORE -> i18n.get("generator.separator.underscore");
            case DOT -> i18n.get("generator.separator.dot");
            case SPACE -> i18n.get("generator.separator.space");
            case NONE -> i18n.get("generator.separator.none");
        };
    }

    private void generateNow(boolean allowAutoCheck) {
        if (isCharacterMode()) {
            PasswordOptions opts = currentPasswordOptions();
            if (opts.allowedChars().isEmpty()) {
                showOptionsError(i18n.get("generator.error.no_chars"));
                updateSummaryLabel();
                return;
            }
            clearOptionsError();

            String generated = PasswordGenerator.generate(opts);
            activePassphraseOptions = null;
            activeAlphabetSize = opts.allowedChars().length();
            setOutputProgrammatically(generated);
            statusLabel.setText(i18n.get("generator.status.generated_chars", generated.length()));
        } else {
            clearOptionsError();
            PassphraseOptions opts = currentPassphraseOptions();
            String generated = PasswordGenerator.generatePassphrase(opts);
            activePassphraseOptions = opts;
            activeAlphabetSize = 0;
            setOutputProgrammatically(generated);
            statusLabel.setText(i18n.get("generator.status.generated_words", opts.wordCount()));
        }
        updateSummaryLabel();

        if (allowAutoCheck && autoCheckBox.isSelected() && !currentPassword().isEmpty()) {
            triggerBreachCheck();
        }
    }

    private void setOutputProgrammatically(String value) {
        updatingOutputProgrammatically = true;
        userEdited = false;
        try {
            outputField.setText(value);
        } finally {
            updatingOutputProgrammatically = false;
        }
    }

    private PasswordOptions currentPasswordOptions() {
        int len = lengthSpinner.getValue() != null ? lengthSpinner.getValue() : PasswordGenerator.DEFAULT_LENGTH;
        String allowed = allowedCharsField.getText() == null ? "" : allowedCharsField.getText();
        return new PasswordOptions(len, allowed);
    }

    private PassphraseOptions currentPassphraseOptions() {
        int words = wordsSpinner.getValue() != null ? wordsSpinner.getValue() : PasswordGenerator.DEFAULT_WORDS;
        PassphraseSeparator sep = separatorBox.getValue() != null ? separatorBox.getValue() : PassphraseSeparator.HYPHEN;
        return new PassphraseOptions(words, sep, capitalizeCheck.isSelected(), includeNumberCheck.isSelected());
    }

    private void updateStrengthUi() {
        String pwd = currentPassword();
        StrengthReport report;
        if (activePassphraseOptions != null) {
            report = PasswordStrengthAnalyzer.analyze(pwd, activePassphraseOptions);
        } else if (activeAlphabetSize > 0) {
            report = PasswordStrengthAnalyzer.analyze(pwd, activeAlphabetSize);
        } else {
            report = PasswordStrengthAnalyzer.analyze(pwd);
        }

        strengthBar.setProgress(report.progress());
        strengthBar.getStyleClass().removeAll(
                "strength-very-weak", "strength-weak", "strength-fair", "strength-strong", "strength-very-strong");
        strengthBadge.getStyleClass().removeAll(
                "status-badge-danger", "status-badge-warning", "status-badge-ok", "status-badge-muted");

        if (pwd.isEmpty()) {
            strengthBar.getStyleClass().add("strength-very-weak");
            strengthBadge.getStyleClass().add("status-badge-muted");
            strengthBadge.setText(i18n.get("generator.strength.empty"));
            metricsLabel.setText("");
        } else {
            switch (report.level()) {
                case VERY_WEAK -> {
                    strengthBar.getStyleClass().add("strength-very-weak");
                    strengthBadge.getStyleClass().add("status-badge-danger");
                    strengthBadge.setText(i18n.get("generator.strength.very_weak"));
                }
                case WEAK -> {
                    strengthBar.getStyleClass().add("strength-weak");
                    strengthBadge.getStyleClass().add("status-badge-danger");
                    strengthBadge.setText(i18n.get("generator.strength.weak"));
                }
                case FAIR -> {
                    strengthBar.getStyleClass().add("strength-fair");
                    strengthBadge.getStyleClass().add("status-badge-warning");
                    strengthBadge.setText(i18n.get("generator.strength.fair"));
                }
                case STRONG -> {
                    strengthBar.getStyleClass().add("strength-strong");
                    strengthBadge.getStyleClass().add("status-badge-ok");
                    strengthBadge.setText(i18n.get("generator.strength.strong"));
                }
                case VERY_STRONG -> {
                    strengthBar.getStyleClass().add("strength-very-strong");
                    strengthBadge.getStyleClass().add("status-badge-ok");
                    strengthBadge.setText(i18n.get("generator.strength.very_strong"));
                }
            }
            long roundedBits = Math.round(report.entropyBits());
            String crackText = i18n.get(report.crackTimeKey());
            metricsLabel.setText(i18n.get("generator.strength.metrics", report.length(), roundedBits, crackText));
        }

        if (report.issueKeys().isEmpty()) {
            issuesLabel.setText("");
            issuesLabel.setVisible(false);
            issuesLabel.setManaged(false);
        } else {
            List<String> messages = report.issueKeys().stream().map(i18n::get).toList();
            issuesLabel.setText(String.join(" · ", messages));
            issuesLabel.setVisible(true);
            issuesLabel.setManaged(true);
        }
    }

    private void triggerBreachCheck() {
        String candidate = currentPassword();
        if (candidate.isEmpty()) {
            return;
        }
        cancelActiveCheck();
        long gen = ++checkGeneration;

        updateBreachUi(true);

        Task<BreachResult> task = new Task<>() {
            @Override
            protected BreachResult call() {
                return auditService.checkPassword(candidate);
            }
        };
        activeCheckTask = task;

        task.setOnSucceeded(ev -> {
            if (disposed || gen != checkGeneration) {
                return;
            }
            activeCheckTask = null;
            BreachResult result = task.getValue();
            lastBreachResult = result != null ? result : BreachResult.error();
            updateBreachUi(false);
        });

        task.setOnFailed(ev -> {
            if (disposed || gen != checkGeneration) {
                return;
            }
            activeCheckTask = null;
            lastBreachResult = BreachResult.error();
            updateBreachUi(false);
        });

        task.setOnCancelled(ev -> {
            if (disposed || gen != checkGeneration) {
                return;
            }
            activeCheckTask = null;
            updateBreachUi(false);
        });

        Thread worker = new Thread(task, "generator-hibp-check-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private void cancelActiveCheck() {
        checkGeneration++;
        Task<BreachResult> running = activeCheckTask;
        activeCheckTask = null;
        if (running != null && running.isRunning()) {
            running.cancel(true);
        }
    }

    private void updateBreachUi(boolean running) {
        checkSpinner.setVisible(running);
        checkSpinner.setManaged(running);
        checkSecurityButton.setDisable(running || currentPassword().isEmpty());

        breachBadge.getStyleClass().removeAll(
                "status-badge-danger", "status-badge-warning", "status-badge-ok", "status-badge-muted");
        breachDetailLabel.getStyleClass().removeAll("muted-label", "error-label");

        if (running) {
            breachBadge.getStyleClass().add("status-badge-muted");
            breachBadge.setText(i18n.get("generator.security.checking"));
            breachDetailLabel.getStyleClass().add("muted-label");
            breachDetailLabel.setText(i18n.get("generator.security.checking_detail"));
            return;
        }

        BreachState state = lastBreachResult.state();
        switch (state) {
            case NOT_CHECKED -> {
                breachBadge.getStyleClass().add("status-badge-muted");
                breachBadge.setText(i18n.get("generator.security.not_checked"));
                breachDetailLabel.getStyleClass().add("muted-label");
                breachDetailLabel.setText(i18n.get("generator.security.not_checked_detail"));
            }
            case SAFE -> {
                breachBadge.getStyleClass().add("status-badge-ok");
                breachBadge.setText(i18n.get("generator.security.safe"));
                breachDetailLabel.getStyleClass().add("muted-label");
                breachDetailLabel.setText(i18n.get("generator.security.safe_detail"));
            }
            case COMPROMISED -> {
                String countStr = NumberFormat.getIntegerInstance(i18n.locale()).format(lastBreachResult.breachCount());
                breachBadge.getStyleClass().add("status-badge-danger");
                breachBadge.setText(i18n.get("audit.badge.compromised.count", countStr));
                breachDetailLabel.getStyleClass().add("error-label");
                breachDetailLabel.setText(i18n.get("generator.security.compromised_detail", countStr));
            }
            case ERROR -> {
                breachBadge.getStyleClass().add("status-badge-muted");
                breachBadge.setText(i18n.get("audit.badge.error"));
                breachDetailLabel.getStyleClass().add("error-label");
                breachDetailLabel.setText(i18n.get("audit.status.checked_error"));
            }
        }
    }

    private void updateActionButtonsState() {
        boolean empty = currentPassword().isEmpty();
        copyButton.setDisable(empty);
        usePasswordButton.setDisable(empty);
        checkSecurityButton.setDisable(empty || (activeCheckTask != null && activeCheckTask.isRunning()));
        updateSummaryLabel();
    }

    private void updateSummaryLabel() {
        if (userEdited) {
            summaryLabel.setText(i18n.get("generator.summary.custom", currentPassword().length()));
        } else if (isCharacterMode()) {
            int pool = currentPasswordOptions().allowedChars().length();
            summaryLabel.setText(i18n.get("generator.summary.chars", currentPassword().length(), pool));
        } else {
            summaryLabel.setText(i18n.get("generator.summary.words", currentPassphraseOptions().wordCount(), currentPassword().length()));
        }
    }

    private void handleCopyPassword() {
        String value = currentPassword();
        if (value.isEmpty()) {
            return;
        }
        ClipboardContent content = new ClipboardContent();
        content.putString(value);
        Clipboard.getSystemClipboard().setContent(content);

        if (pendingClipboardClear != null) {
            pendingClipboardClear.cancel(false);
        }
        pendingClipboardClear = clipboardScheduler.schedule(() -> Platform.runLater(() -> {
            Clipboard cb = Clipboard.getSystemClipboard();
            if (cb.hasString() && value.equals(cb.getString())) {
                cb.clear();
            }
        }), CLIPBOARD_CLEAR_SECONDS, TimeUnit.SECONDS);

        statusLabel.setText(i18n.get("status.copied.pass"));
    }

    private void showOptionsError(String message) {
        optionsErrorLabel.setText(message);
        optionsErrorLabel.setVisible(true);
        optionsErrorLabel.setManaged(true);
    }

    private void clearOptionsError() {
        optionsErrorLabel.setText("");
        optionsErrorLabel.setVisible(false);
        optionsErrorLabel.setManaged(false);
    }

    private Window window() {
        return getScene() != null ? getScene().getWindow() : null;
    }
}
