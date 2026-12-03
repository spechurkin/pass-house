package com.passhouse.ui;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.audit.PasswordAuditService.BreachAuditReport;
import com.passhouse.audit.PasswordAuditService.BreachResult;
import com.passhouse.audit.PasswordAuditService.BreachState;
import com.passhouse.audit.PasswordAuditService.DuplicateGroup;
import com.passhouse.model.PasswordEntry;
import com.passhouse.model.VaultData;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Window;

import java.text.NumberFormat;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Dialog displaying local duplicate-password findings and on-demand HIBP k-Anonymity
 * breach checks across the entire unlocked vault.
 */
final class PasswordAuditDialog {

    private PasswordAuditDialog() {
    }

    static void show(
            Window owner,
            I18n i18n,
            ThemeManager themeManager,
            VaultData vault,
            PasswordAuditService auditService,
            Map<String, BreachResult> breachCache,
            Consumer<PasswordEntry> onEditEntry,
            Consumer<PasswordEntry> onLocateEntry,
            Runnable onAuditStateChanged
    ) {
        Dialog<Void> dialog = createDialog(
                owner,
                i18n,
                themeManager,
                vault,
                auditService,
                breachCache,
                onEditEntry,
                onLocateEntry,
                onAuditStateChanged
        );
        dialog.showAndWait();
    }

    static Dialog<Void> createDialog(
            Window owner,
            I18n i18n,
            ThemeManager themeManager,
            VaultData vault,
            PasswordAuditService auditService,
            Map<String, BreachResult> breachCache,
            Consumer<PasswordEntry> onEditEntry,
            Consumer<PasswordEntry> onLocateEntry,
            Runnable onAuditStateChanged
    ) {
        Dialog<Void> dialog = new Dialog<>();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.setTitle(i18n.get("audit.dialog.title"));
        dialog.setResizable(true);
        themeManager.applyToDialog(dialog);

        ButtonType closeType = new ButtonType(i18n.get("audit.action.close"), ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().setAll(closeType);
        Button closeButton = (Button) dialog.getDialogPane().lookupButton(closeType);
        closeButton.getStyleClass().add("secondary-button");

        // Summary cards
        Label totalValue = new Label();
        totalValue.getStyleClass().add("audit-summary-value");
        Label totalSub = new Label();
        totalSub.getStyleClass().add("audit-summary-sub");
        VBox totalCard = buildSummaryCard(i18n.get("audit.summary.total"), totalValue, totalSub);

        Label compromisedValue = new Label();
        compromisedValue.getStyleClass().add("audit-summary-value");
        Label compromisedSub = new Label();
        compromisedSub.getStyleClass().add("audit-summary-sub");
        VBox compromisedCard = buildSummaryCard(i18n.get("audit.summary.compromised"), compromisedValue, compromisedSub);

        Label duplicatesValue = new Label();
        duplicatesValue.getStyleClass().add("audit-summary-value");
        Label duplicatesSub = new Label();
        duplicatesSub.getStyleClass().add("audit-summary-sub");
        VBox duplicatesCard = buildSummaryCard(i18n.get("audit.summary.duplicates"), duplicatesValue, duplicatesSub);

        HBox summaryRow = new HBox(10, totalCard, compromisedCard, duplicatesCard);
        HBox.setHgrow(totalCard, Priority.ALWAYS);
        HBox.setHgrow(compromisedCard, Priority.ALWAYS);
        HBox.setHgrow(duplicatesCard, Priority.ALWAYS);

        // Breach check action bar
        Button checkBreachesBtn = new Button();
        checkBreachesBtn.setGraphic(SvgIcons.createUi("shield", 14));
        checkBreachesBtn.setGraphicTextGap(6);
        checkBreachesBtn.getStyleClass().add("primary-button");
        checkBreachesBtn.setMinWidth(Region.USE_PREF_SIZE);

        Button cancelCheckBtn = new Button(i18n.get("audit.action.cancel"));
        cancelCheckBtn.getStyleClass().add("secondary-button");
        cancelCheckBtn.setMinWidth(Region.USE_PREF_SIZE);
        cancelCheckBtn.setVisible(false);
        cancelCheckBtn.setManaged(false);

        ProgressIndicator progressSpinner = new ProgressIndicator();
        progressSpinner.setPrefSize(18, 18);
        progressSpinner.setMinSize(18, 18);
        progressSpinner.setMaxSize(18, 18);
        progressSpinner.setVisible(false);
        progressSpinner.setManaged(false);

        Label statusLabel = new Label();
        statusLabel.setWrapText(true);
        statusLabel.getStyleClass().add("muted-label");
        HBox.setHgrow(statusLabel, Priority.ALWAYS);

        HBox actionControlsRow = new HBox(10, checkBreachesBtn, cancelCheckBtn, progressSpinner, statusLabel);
        actionControlsRow.setAlignment(Pos.CENTER_LEFT);

        Label privacyNote = new Label(i18n.get("audit.privacy.note"));
        privacyNote.getStyleClass().add("muted-label");
        privacyNote.setWrapText(true);

        VBox actionBar = new VBox(8, actionControlsRow, privacyNote);
        actionBar.getStyleClass().add("audit-action-bar");

        // Filter bar
        ToggleGroup filterGroup = new ToggleGroup();
        ToggleButton allFilterBtn = new ToggleButton();
        allFilterBtn.getStyleClass().add("tag-chip");
        allFilterBtn.setToggleGroup(filterGroup);
        allFilterBtn.setSelected(true);

        ToggleButton compromisedFilterBtn = new ToggleButton();
        compromisedFilterBtn.getStyleClass().add("tag-chip");
        compromisedFilterBtn.setToggleGroup(filterGroup);

        ToggleButton duplicatesFilterBtn = new ToggleButton();
        duplicatesFilterBtn.getStyleClass().add("tag-chip");
        duplicatesFilterBtn.setToggleGroup(filterGroup);

        HBox filterBar = new HBox(6, allFilterBtn, compromisedFilterBtn, duplicatesFilterBtn);
        filterBar.setAlignment(Pos.CENTER_LEFT);

        // Issues table
        ObservableList<AuditRow> displayedRows = FXCollections.observableArrayList();
        TableView<AuditRow> issuesTable = new TableView<>(displayedRows);
        issuesTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        issuesTable.setPrefHeight(310);
        Label placeholderLabel = new Label();
        placeholderLabel.getStyleClass().add("muted-label");
        placeholderLabel.setWrapText(true);
        issuesTable.setPlaceholder(placeholderLabel);

        TableColumn<AuditRow, String> groupCol = new TableColumn<>(i18n.get("audit.col.group"));
        groupCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().groupName()));
        groupCol.setMinWidth(95);
        groupCol.setPrefWidth(115);

        TableColumn<AuditRow, String> domainCol = new TableColumn<>(i18n.get("audit.col.domain"));
        domainCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().entry().domain()));
        domainCol.setMinWidth(130);
        domainCol.setPrefWidth(155);
        domainCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    getStyleClass().remove("domain-cell");
                    return;
                }
                setText(item);
                if (!getStyleClass().contains("domain-cell")) {
                    getStyleClass().add("domain-cell");
                }
            }
        });

        TableColumn<AuditRow, String> userCol = new TableColumn<>(i18n.get("audit.col.username"));
        userCol.setCellValueFactory(data -> {
            String user = data.getValue().entry().username();
            return new ReadOnlyStringWrapper(user.isEmpty() ? "-" : user);
        });
        userCol.setMinWidth(110);
        userCol.setPrefWidth(135);

        TableColumn<AuditRow, Void> issuesCol = new TableColumn<>(i18n.get("audit.col.issues"));
        issuesCol.setSortable(false);
        issuesCol.setMinWidth(205);
        issuesCol.setPrefWidth(225);
        issuesCol.setCellFactory(col -> new TableCell<>() {
            private final HBox badges = new HBox(6);

            {
                badges.setAlignment(Pos.CENTER_LEFT);
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                AuditRow row = getTableRow() != null ? getTableRow().getItem() : null;
                if (empty || row == null) {
                    setGraphic(null);
                    return;
                }
                badges.getChildren().clear();
                NumberFormat intFormat = NumberFormat.getIntegerInstance(i18n.locale());
                if (row.isCompromised()) {
                    String formattedCount = intFormat.format(row.breachResult().breachCount());
                    Label badge = new Label(i18n.get("audit.badge.compromised.count", formattedCount));
                    badge.getStyleClass().addAll("status-badge", "status-badge-danger");
                    badge.setTooltip(new Tooltip(i18n.get("audit.badge.compromised.tooltip", formattedCount)));
                    badges.getChildren().add(badge);
                } else if (row.isError()) {
                    Label badge = new Label(i18n.get("audit.badge.error"));
                    badge.getStyleClass().addAll("status-badge", "status-badge-muted");
                    badge.setTooltip(new Tooltip(i18n.get("audit.badge.error.tooltip")));
                    badges.getChildren().add(badge);
                }
                if (row.isDuplicate()) {
                    String countText = intFormat.format(row.duplicateCount());
                    Label badge = new Label(i18n.get("audit.badge.duplicate", countText));
                    badge.getStyleClass().addAll("status-badge", "status-badge-warning");
                    String peers = formatPeerSummary(row.entry(), row.duplicateGroup());
                    badge.setTooltip(new Tooltip(i18n.get("audit.badge.duplicate.tooltip", countText, peers)));
                    badges.getChildren().add(badge);
                }
                setGraphic(badges);
            }
        });

        final FilterMode[] activeFilter = {FilterMode.ALL};
        final Runnable[] refreshHolder = new Runnable[1];

        TableColumn<AuditRow, Void> actionsCol = new TableColumn<>(i18n.get("audit.col.actions"));
        actionsCol.setSortable(false);
        actionsCol.setMinWidth(148);
        actionsCol.setMaxWidth(175);
        actionsCol.setCellFactory(col -> new TableCell<>() {
            private final Button editBtn = new Button(i18n.get("audit.action.edit"));
            private final Button locateBtn = new Button(i18n.get("audit.action.locate"));
            private final HBox box = new HBox(6, editBtn, locateBtn);

            {
                editBtn.getStyleClass().add("row-action-button");
                locateBtn.getStyleClass().add("row-action-button");
                box.setAlignment(Pos.CENTER_LEFT);
                editBtn.setOnAction(e -> {
                    AuditRow row = getTableRow() != null ? getTableRow().getItem() : null;
                    if (row != null && onEditEntry != null) {
                        onEditEntry.accept(row.entry());
                        if (refreshHolder[0] != null) {
                            refreshHolder[0].run();
                        }
                        if (onAuditStateChanged != null) {
                            onAuditStateChanged.run();
                        }
                    }
                });
                locateBtn.setOnAction(e -> {
                    AuditRow row = getTableRow() != null ? getTableRow().getItem() : null;
                    if (row != null && onLocateEntry != null) {
                        onLocateEntry.accept(row.entry());
                        dialog.close();
                    }
                });
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                AuditRow row = getTableRow() != null ? getTableRow().getItem() : null;
                setGraphic((empty || row == null) ? null : box);
            }
        });

        issuesTable.getColumns().setAll(List.of(groupCol, domainCol, userCol, issuesCol, actionsCol));
        VBox.setVgrow(issuesTable, Priority.ALWAYS);

        final boolean[] breachCheckCompleted = {hasDefinitiveResults(vault.entries(), breachCache)};

        Runnable refreshView = () -> {
            List<PasswordEntry> allEntries = vault.entries();
            List<DuplicateGroup> duplicateGroups = PasswordAuditService.findDuplicateGroups(allEntries);
            Map<String, List<PasswordEntry>> duplicatesById = PasswordAuditService.buildDuplicateEntryMap(allEntries);

            Set<String> uniqueHashes = new HashSet<>();
            int compromisedEntries = 0;
            int checkedEntries = 0;
            int duplicateEntries = duplicatesById.size();

            List<AuditRow> allIssueRows = new ArrayList<>();
            for (PasswordEntry entry : allEntries) {
                String hash = PasswordAuditService.sha1Hex(entry.password());
                uniqueHashes.add(hash);
                BreachResult breachResult = breachCache.getOrDefault(hash, BreachResult.notChecked());
                if (breachResult.isDefinitive()) {
                    checkedEntries++;
                    if (breachResult.isCompromised()) {
                        compromisedEntries++;
                    }
                }
                List<PasswordEntry> dupGroup = duplicatesById.get(entry.id());
                boolean hasIssue = breachResult.isCompromised()
                        || breachResult.state() == BreachState.ERROR
                        || (dupGroup != null && dupGroup.size() >= 2);
                if (hasIssue) {
                    String groupName = vault.findGroup(entry.groupId())
                            .map(i18n::groupDisplayName)
                            .orElse(entry.groupId());
                    allIssueRows.add(new AuditRow(entry, groupName, breachResult, dupGroup));
                }
            }

            allIssueRows.sort(Comparator
                    .comparing((AuditRow r) -> r.isCompromised() ? 0 : (r.isDuplicate() ? 1 : 2))
                    .thenComparing(Comparator.comparingLong((AuditRow r) -> r.isCompromised() ? r.breachResult().breachCount() : 0L).reversed())
                    .thenComparing(Comparator.comparingInt(AuditRow::duplicateCount).reversed())
                    .thenComparing(r -> r.entry().domain(), String.CASE_INSENSITIVE_ORDER)
                    .thenComparing(r -> r.entry().username(), String.CASE_INSENSITIVE_ORDER));

            NumberFormat intFormat = NumberFormat.getIntegerInstance(i18n.locale());
            totalValue.setText(intFormat.format(allEntries.size()));
            totalSub.setText(i18n.get("audit.summary.unique", intFormat.format(uniqueHashes.size())));

            boolean anyChecked = checkedEntries > 0 || (allEntries.isEmpty() && breachCheckCompleted[0]);
            compromisedCard.getStyleClass().removeAll("audit-summary-card-danger", "audit-summary-card-ok");
            if (!anyChecked) {
                compromisedValue.setText("—");
                compromisedSub.setText(i18n.get("audit.summary.not_checked"));
            } else {
                compromisedValue.setText(intFormat.format(compromisedEntries));
                if (compromisedEntries > 0) {
                    compromisedCard.getStyleClass().add("audit-summary-card-danger");
                    compromisedSub.setText(i18n.get("audit.badge.compromised"));
                } else {
                    compromisedCard.getStyleClass().add("audit-summary-card-ok");
                    compromisedSub.setText(i18n.get("audit.summary.checked_ok"));
                }
            }

            duplicatesCard.getStyleClass().removeAll("audit-summary-card-warning", "audit-summary-card-ok");
            duplicatesValue.setText(intFormat.format(duplicateEntries));
            if (duplicateEntries > 0) {
                duplicatesCard.getStyleClass().add("audit-summary-card-warning");
                duplicatesSub.setText(i18n.get("audit.summary.duplicate_groups", intFormat.format(duplicateGroups.size())));
            } else {
                duplicatesCard.getStyleClass().add("audit-summary-card-ok");
                duplicatesSub.setText(i18n.get("audit.summary.duplicates_ok"));
            }

            checkBreachesBtn.setText(i18n.get(anyChecked ? "audit.action.recheck_breaches" : "audit.action.check_breaches"));
            checkBreachesBtn.setDisable(allEntries.isEmpty() || cancelCheckBtn.isVisible());

            allFilterBtn.setText(i18n.get("audit.filter.all", intFormat.format(allIssueRows.size())));
            compromisedFilterBtn.setText(i18n.get("audit.filter.compromised", intFormat.format(compromisedEntries)));
            duplicatesFilterBtn.setText(i18n.get("audit.filter.duplicates", intFormat.format(duplicateEntries)));

            List<AuditRow> filtered = switch (activeFilter[0]) {
                case ALL -> allIssueRows;
                case COMPROMISED -> allIssueRows.stream().filter(AuditRow::isCompromised).toList();
                case DUPLICATES -> allIssueRows.stream().filter(AuditRow::isDuplicate).toList();
            };
            displayedRows.setAll(filtered);

            if (allEntries.isEmpty()) {
                placeholderLabel.setText(i18n.get("audit.status.empty"));
            } else if (filtered.isEmpty()) {
                if (activeFilter[0] == FilterMode.ALL) {
                    placeholderLabel.setText(i18n.get(anyChecked
                            ? "audit.empty.clean"
                            : "audit.empty.no_duplicates_unchecked"));
                } else {
                    placeholderLabel.setText(i18n.get("audit.empty.filter"));
                }
            }
            issuesTable.refresh();
        };
        refreshHolder[0] = refreshView;

        allFilterBtn.setOnAction(e -> {
            activeFilter[0] = FilterMode.ALL;
            allFilterBtn.setSelected(true);
            refreshView.run();
        });
        compromisedFilterBtn.setOnAction(e -> {
            activeFilter[0] = FilterMode.COMPROMISED;
            compromisedFilterBtn.setSelected(true);
            refreshView.run();
        });
        duplicatesFilterBtn.setOnAction(e -> {
            activeFilter[0] = FilterMode.DUPLICATES;
            duplicatesFilterBtn.setSelected(true);
            refreshView.run();
        });

        @SuppressWarnings("unchecked") final Task<BreachAuditReport>[] activeTask = new Task[1];
        final AtomicBoolean[] activeCancelFlag = new AtomicBoolean[1];

        Runnable stopActiveCheck = () -> {
            if (activeCancelFlag[0] != null) {
                activeCancelFlag[0].set(true);
            }
            Task<BreachAuditReport> running = activeTask[0];
            if (running != null && running.isRunning()) {
                running.cancel(true);
            }
        };

        Runnable setRunningUi = () -> {
            checkBreachesBtn.setDisable(true);
            cancelCheckBtn.setVisible(true);
            cancelCheckBtn.setManaged(true);
            progressSpinner.setVisible(true);
            progressSpinner.setManaged(true);
        };

        Runnable clearRunningUi = () -> {
            cancelCheckBtn.setVisible(false);
            cancelCheckBtn.setManaged(false);
            progressSpinner.setVisible(false);
            progressSpinner.setManaged(false);
            checkBreachesBtn.setDisable(vault.entries().isEmpty());
        };

        cancelCheckBtn.setOnAction(e -> {
            stopActiveCheck.run();
            clearRunningUi.run();
            setStatusText(statusLabel, i18n.get("audit.status.cancelled"), false);
        });

        checkBreachesBtn.setOnAction(e -> {
            List<PasswordEntry> snapshot = vault.entries();
            if (snapshot.isEmpty()) {
                setStatusText(statusLabel, i18n.get("audit.status.empty"), false);
                return;
            }
            stopActiveCheck.run();
            AtomicBoolean cancelled = new AtomicBoolean(false);
            activeCancelFlag[0] = cancelled;
            boolean forceRefresh = breachCheckCompleted[0];

            setRunningUi.run();
            setStatusText(statusLabel, i18n.get("audit.progress.checking", 0, "..."), false);

            Task<BreachAuditReport> task = new Task<>() {
                @Override
                protected BreachAuditReport call() {
                    return auditService.checkBreaches(
                            snapshot,
                            breachCache,
                            forceRefresh,
                            () -> cancelled.get() || isCancelled(),
                            (done, total) -> Platform.runLater(() -> {
                                if (!cancelled.get() && !isCancelled()) {
                                    setStatusText(statusLabel, i18n.get("audit.progress.checking", done, total), false);
                                }
                            })
                    );
                }
            };
            activeTask[0] = task;

            task.setOnSucceeded(ev -> {
                if (activeTask[0] != task) {
                    return;
                }
                activeTask[0] = null;
                clearRunningUi.run();
                BreachAuditReport report = task.getValue();
                if (report != null) {
                    breachCache.putAll(report.resultsByHash());
                }
                if (report == null || report.cancelled()) {
                    setStatusText(statusLabel, i18n.get("audit.status.cancelled"), false);
                } else {
                    breachCheckCompleted[0] = true;
                    if (report.failedPrefixes() > 0 && report.checkedUniquePasswords() == 0) {
                        setStatusText(statusLabel, i18n.get("audit.status.checked_error"), true);
                    } else if (report.failedPrefixes() > 0) {
                        setStatusText(statusLabel, i18n.get("audit.status.checked_partial", report.failedPrefixes()), true);
                    } else {
                        long compromisedEntryCount = vault.entries().stream()
                                .filter(entry -> breachCache.getOrDefault(
                                        PasswordAuditService.sha1Hex(entry.password()),
                                        BreachResult.notChecked()
                                ).isCompromised())
                                .count();
                        if (compromisedEntryCount > 0) {
                            String countStr = NumberFormat.getIntegerInstance(i18n.locale()).format(compromisedEntryCount);
                            setStatusText(statusLabel, i18n.get("audit.status.checked_found", countStr), true);
                        } else {
                            setStatusText(statusLabel, i18n.get("audit.status.checked_clean"), false);
                        }
                    }
                }
                refreshView.run();
                if (onAuditStateChanged != null) {
                    onAuditStateChanged.run();
                }
            });

            task.setOnCancelled(ev -> {
                if (activeTask[0] == task) {
                    activeTask[0] = null;
                    clearRunningUi.run();
                    setStatusText(statusLabel, i18n.get("audit.status.cancelled"), false);
                    refreshView.run();
                }
            });

            task.setOnFailed(ev -> {
                if (activeTask[0] == task) {
                    activeTask[0] = null;
                    clearRunningUi.run();
                    setStatusText(statusLabel, i18n.get("audit.status.checked_error"), true);
                    refreshView.run();
                }
            });

            Thread worker = new Thread(task, "vault-breach-audit-worker");
            worker.setDaemon(true);
            worker.start();
        });

        dialog.setOnHidden(e -> stopActiveCheck.run());

        VBox content = new VBox(12, summaryRow, actionBar, filterBar, issuesTable);
        content.setPadding(new Insets(14));
        content.setPrefWidth(760);
        content.setPrefHeight(540);
        dialog.getDialogPane().setContent(content);

        refreshView.run();
        return dialog;
    }

    static String formatPeerSummary(PasswordEntry self, List<PasswordEntry> group) {
        if (group == null || group.isEmpty()) {
            return "";
        }
        List<String> labels = new ArrayList<>();
        int extra = 0;
        for (PasswordEntry peer : group) {
            if (self != null && peer.id().equals(self.id())) {
                continue;
            }
            if (labels.size() < 4) {
                labels.add(peer.username().isEmpty()
                        ? peer.domain()
                        : peer.domain() + " (" + peer.username() + ")");
            } else {
                extra++;
            }
        }
        if (extra > 0) {
            labels.add("+" + extra);
        }
        return String.join(", ", labels);
    }

    private static boolean hasDefinitiveResults(List<PasswordEntry> entries, Map<String, BreachResult> breachCache) {
        if (entries.isEmpty() || breachCache.isEmpty()) {
            return false;
        }
        for (PasswordEntry entry : entries) {
            BreachResult res = breachCache.get(PasswordAuditService.sha1Hex(entry.password()));
            if (res != null && res.isDefinitive()) {
                return true;
            }
        }
        return false;
    }

    private static VBox buildSummaryCard(String title, Label valueLabel, Label subLabel) {
        Label titleLabel = new Label(title);
        titleLabel.getStyleClass().add("audit-summary-title");
        VBox card = new VBox(3, titleLabel, valueLabel, subLabel);
        card.getStyleClass().add("audit-summary-card");
        card.setMinWidth(160);
        return card;
    }

    private static void setStatusText(Label label, String text, boolean isError) {
        label.setText(text);
        label.getStyleClass().removeAll("muted-label", "error-label");
        label.getStyleClass().add(isError ? "error-label" : "muted-label");
    }

    private enum FilterMode {
        ALL,
        COMPROMISED,
        DUPLICATES
    }

    private record AuditRow(
            PasswordEntry entry,
            String groupName,
            BreachResult breachResult,
            List<PasswordEntry> duplicateGroup
    ) {
        boolean isCompromised() {
            return breachResult != null && breachResult.isCompromised();
        }

        boolean isError() {
            return breachResult != null && breachResult.state() == BreachState.ERROR;
        }

        boolean isDuplicate() {
            return duplicateGroup != null && duplicateGroup.size() >= 2;
        }

        int duplicateCount() {
            return duplicateGroup == null ? 0 : duplicateGroup.size();
        }
    }
}
