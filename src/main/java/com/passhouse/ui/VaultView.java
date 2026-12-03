package com.passhouse.ui;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.audit.PasswordAuditService.BreachResult;
import com.passhouse.crypto.PasswordGenerator;
import com.passhouse.importer.BrowserCsvImporter;
import com.passhouse.importer.CsvImportResult;
import com.passhouse.model.DomainNormalizer;
import com.passhouse.model.PasswordEntry;
import com.passhouse.model.PasswordGroup;
import com.passhouse.model.VaultData;
import com.passhouse.storage.GroupIconStore;
import com.passhouse.storage.VaultSessionStore;
import com.passhouse.storage.VaultStorage;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.input.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import javafx.util.StringConverter;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.NumberFormat;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

public final class VaultView extends BorderPane {

    private static final int CLIPBOARD_CLEAR_SECONDS = 30;
    private static final double SIDEBAR_EXPANDED_WIDTH = 256;
    private static final double SIDEBAR_COLLAPSED_WIDTH = 62;
    private static final double AUTO_COLLAPSE_WIDTH = 780;
    private static final double AUTO_EXPAND_WIDTH = 860;
    private final VaultStorage storage;
    private final BrowserCsvImporter csvImporter = new BrowserCsvImporter();
    private final PasswordAuditService auditService;
    private final I18n i18n;
    private final ThemeManager themeManager;
    private final GroupIconStore iconStore;
    private final Path vaultPath;
    private final VaultData vault;
    private final char[] masterPassword;
    private final String algorithmId;
    private final VaultActions actions;
    private final Runnable i18nListener;
    private final Map<String, BreachResult> breachCache = new ConcurrentHashMap<>();
    private final ExecutorService saveExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "vault-save-worker");
        t.setDaemon(true);
        return t;
    });
    private final ScheduledExecutorService clipboardScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "clipboard-clear-worker");
        t.setDaemon(true);
        return t;
    });
    // Left sidebar controls
    private final VBox sidebarPanel = new VBox(10);
    private final HBox sidebarHeader = new HBox(8);
    private final Button sidebarToggleButton = new Button();
    private final Label sidebarTitleLabel = new Label();
    private final MenuItem openVaultMenuItem = new MenuItem();
    private final MenuItem createVaultMenuItem = new MenuItem();
    private final MenuButton addVaultButton = new MenuButton();
    private final VBox sidebarVaultsBox = new VBox(8);
    private final VBox sidebarFooterBox = new VBox(6);
    private final Button lockAllButton = new Button();
    private final Button generatorButton = new Button();
    private final Button settingsButton = new Button();
    private final Set<Path> expandedVaultPaths = new HashSet<>();
    private final Map<Path, List<GroupSummary>> remoteVaultGroups = new HashMap<>();
    private final Set<Path> loadingVaultPaths = new HashSet<>();
    private final Set<Path> failedVaultPaths = new HashSet<>();
    // Top bar controls (app title and cipher name intentionally omitted)
    private final Button activeGroupIconButton = new Button();
    private final Label activeGroupTitleLabel = new Label();
    private final TextField searchField = new TextField();
    private final HBox searchBox = new HBox(4);
    private final Button auditButton = new Button();
    private final Button importButton = new Button();
    private final Button lockButton = new Button();
    // Main workspace controls
    private final TextField quickUrlField = new TextField();
    private final TextField quickUserField = new TextField();
    private final PasswordField quickPassField = new PasswordField();
    private final TextField quickTagsField = new TextField();
    private final Button quickAddButton = new Button();
    private final FlowPane tagFilterBar = new FlowPane();
    private final Button clearSelectionButton = new Button();
    private final Button deleteSelectedButton = new Button();
    private final HBox selectionActionsBox = new HBox(6, clearSelectionButton, deleteSelectedButton);
    private final TableView<PasswordEntry> table = new TableView<>();
    private final ObservableList<PasswordEntry> displayedEntries = FXCollections.observableArrayList();
    private final Set<String> revealedEntryIds = new HashSet<>();
    private final Set<String> selectedEntryIds = new LinkedHashSet<>();
    private final TableColumn<PasswordEntry, Void> selectCol = new TableColumn<>();
    private final CheckBox selectAllCheckBox = new CheckBox();
    private final TableColumn<PasswordEntry, String> domainCol = new TableColumn<>();
    private final TableColumn<PasswordEntry, String> userCol = new TableColumn<>();
    private final TableColumn<PasswordEntry, String> passCol = new TableColumn<>();
    private final TableColumn<PasswordEntry, String> tagsCol = new TableColumn<>();
    private final TableColumn<PasswordEntry, Void> actionsCol = new TableColumn<>();
    private final Label tablePlaceholder = new Label();
    private final Label statusLabel = new Label();
    private final Label countLabel = new Label();
    private Map<String, List<PasswordEntry>> duplicateEntriesById = Map.of();
    private List<VaultSessionStore.OpenVault> openVaults;
    private ScheduledFuture<?> pendingClipboardClear;
    private boolean sidebarCollapsed;
    private boolean userSidebarOverride;
    private String selectedTag = "";
    private int lastSelectionAnchorIndex = -1;
    private boolean lastCheckboxShiftDown;
    private String activeGroupId;
    private volatile boolean closed;

    public VaultView(
            VaultStorage storage,
            I18n i18n,
            ThemeManager themeManager,
            GroupIconStore iconStore,
            Path vaultPath,
            VaultData vault,
            char[] masterPassword,
            String algorithmId,
            String initialGroupId,
            String initialStatus,
            List<VaultSessionStore.OpenVault> openVaults,
            VaultActions actions
    ) {
        this(
                storage,
                i18n,
                themeManager,
                iconStore,
                new PasswordAuditService(),
                vaultPath,
                vault,
                masterPassword,
                algorithmId,
                initialGroupId,
                initialStatus,
                openVaults,
                actions
        );
    }

    VaultView(
            VaultStorage storage,
            I18n i18n,
            ThemeManager themeManager,
            GroupIconStore iconStore,
            PasswordAuditService auditService,
            Path vaultPath,
            VaultData vault,
            char[] masterPassword,
            String algorithmId,
            String initialGroupId,
            String initialStatus,
            List<VaultSessionStore.OpenVault> openVaults,
            VaultActions actions
    ) {
        this.storage = storage;
        this.i18n = i18n;
        this.themeManager = themeManager;
        this.iconStore = iconStore;
        this.auditService = auditService;
        this.vaultPath = vaultPath.toAbsolutePath().normalize();
        this.vault = vault;
        this.masterPassword = masterPassword;
        this.algorithmId = algorithmId;
        this.openVaults = List.copyOf(openVaults);
        this.actions = actions;
        this.activeGroupId = (initialGroupId != null && vault.findGroup(initialGroupId).isPresent())
                ? initialGroupId
                : vault.groups().getFirst().id();
        this.expandedVaultPaths.add(this.vaultPath);

        getStyleClass().add("vault-shell");

        BorderPane mainArea = new BorderPane();
        mainArea.setTop(buildTopBar());
        mainArea.setCenter(buildWorkspaceBody());
        mainArea.setBottom(buildStatusBar());

        setLeft(buildSidebar());
        setCenter(mainArea);

        widthProperty().addListener((obs, oldW, newW) -> {
            if (userSidebarOverride) {
                return;
            }
            double w = newW.doubleValue();
            if (w > 0 && w < AUTO_COLLAPSE_WIDTH && !sidebarCollapsed) {
                applySidebarCollapsed(true);
            } else if (w >= AUTO_EXPAND_WIDTH && sidebarCollapsed) {
                applySidebarCollapsed(false);
            }
        });

        this.i18nListener = this::refreshTextsAndView;
        i18n.addListener(i18nListener);

        refreshTextsAndView();
        setStatus(initialStatus != null ? initialStatus : i18n.get("status.ready"));
    }

    private static boolean isInsideButtonBase(Object target, Node boundary) {
        if (!(target instanceof Node node)) {
            return false;
        }
        for (Node current = node; current != null && current != boundary; current = current.getParent()) {
            if (current instanceof ButtonBase) {
                return true;
            }
        }
        return false;
    }

    public void updateOpenVaults(List<VaultSessionStore.OpenVault> updated) {
        this.openVaults = List.copyOf(updated);
        Set<Path> validPaths = new HashSet<>();
        for (VaultSessionStore.OpenVault entry : this.openVaults) {
            validPaths.add(entry.path());
            if (!entry.unlocked()) {
                remoteVaultGroups.remove(entry.path());
                expandedVaultPaths.remove(entry.path());
                failedVaultPaths.remove(entry.path());
            }
        }
        remoteVaultGroups.keySet().retainAll(validPaths);
        expandedVaultPaths.retainAll(validPaths);
        expandedVaultPaths.add(vaultPath);
        rebuildSidebarVaults();
    }

    public void flushAndClose() {
        if (closed) {
            return;
        }
        closed = true;
        breachCache.clear();
        duplicateEntriesById = Map.of();
        i18n.removeListener(i18nListener);
        clipboardScheduler.shutdownNow();
        saveExecutor.shutdown();
        try {
            saveExecutor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            Arrays.fill(masterPassword, '\0');
        }
    }

    private VBox buildSidebar() {
        sidebarPanel.getStyleClass().add("sidebar-panel");
        sidebarPanel.setPrefWidth(SIDEBAR_EXPANDED_WIDTH);
        sidebarPanel.setMinWidth(SIDEBAR_EXPANDED_WIDTH);
        sidebarPanel.setMaxWidth(SIDEBAR_EXPANDED_WIDTH);

        sidebarToggleButton.setGraphic(SvgIcons.createUi("panel-left", 18));
        sidebarToggleButton.getStyleClass().addAll("icon-only-button", "sidebar-toggle-btn");
        sidebarToggleButton.setOnAction(e -> {
            userSidebarOverride = true;
            applySidebarCollapsed(!sidebarCollapsed);
        });

        sidebarTitleLabel.getStyleClass().add("sidebar-title");
        sidebarTitleLabel.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(sidebarTitleLabel, Priority.ALWAYS);

        openVaultMenuItem.setOnAction(e -> handleChooseOpenVault());
        createVaultMenuItem.setOnAction(e -> handleChooseCreateVault());
        addVaultButton.setGraphic(SvgIcons.createUi("plus", 14));
        addVaultButton.getItems().setAll(openVaultMenuItem, createVaultMenuItem);
        addVaultButton.getStyleClass().add("vault-add-button");
        addVaultButton.setMinWidth(Region.USE_PREF_SIZE);

        sidebarHeader.getChildren().setAll(sidebarToggleButton, sidebarTitleLabel, addVaultButton);
        sidebarHeader.setAlignment(Pos.CENTER_LEFT);
        sidebarHeader.getStyleClass().add("sidebar-header");

        sidebarVaultsBox.setFillWidth(true);
        ScrollPane scroll = new ScrollPane(sidebarVaultsBox);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.getStyleClass().add("sidebar-scroll");
        VBox.setVgrow(scroll, Priority.ALWAYS);

        lockAllButton.setGraphic(SvgIcons.createUi("lock-closed", 13));
        lockAllButton.setGraphicTextGap(6);
        lockAllButton.getStyleClass().add("secondary-button");
        lockAllButton.setMaxWidth(Double.MAX_VALUE);
        lockAllButton.setOnAction(e -> {
            flushAndClose();
            actions.onLockAllVaults();
        });

        generatorButton.setGraphic(SvgIcons.createUi("bolt", 16));
        generatorButton.setGraphicTextGap(9);
        generatorButton.getStyleClass().addAll("sidebar-generator-btn", "generator-nav-button");
        generatorButton.setMaxWidth(Double.MAX_VALUE);
        generatorButton.setOnAction(e -> actions.onOpenGenerator(null));

        settingsButton.setGraphic(SvgIcons.createUi("cog", 16));
        settingsButton.setGraphicTextGap(9);
        settingsButton.getStyleClass().addAll("sidebar-settings-btn", "settings-button");
        settingsButton.setMaxWidth(Double.MAX_VALUE);
        settingsButton.setOnAction(e -> SettingsDialog.show(window(), i18n, themeManager));

        sidebarFooterBox.getStyleClass().add("sidebar-footer");
        sidebarFooterBox.setAlignment(Pos.CENTER_LEFT);
        sidebarFooterBox.getChildren().setAll(lockAllButton, generatorButton, settingsButton);

        sidebarPanel.getChildren().setAll(sidebarHeader, scroll, sidebarFooterBox);
        return sidebarPanel;
    }

    private void applySidebarCollapsed(boolean collapsed) {
        this.sidebarCollapsed = collapsed;
        double width = collapsed ? SIDEBAR_COLLAPSED_WIDTH : SIDEBAR_EXPANDED_WIDTH;
        sidebarPanel.setPrefWidth(width);
        sidebarPanel.setMinWidth(width);
        sidebarPanel.setMaxWidth(width);

        sidebarPanel.getStyleClass().remove("sidebar-panel-collapsed");
        if (collapsed) {
            sidebarPanel.getStyleClass().add("sidebar-panel-collapsed");
        }

        sidebarHeader.setAlignment(collapsed ? Pos.CENTER : Pos.CENTER_LEFT);
        sidebarTitleLabel.setVisible(!collapsed);
        sidebarTitleLabel.setManaged(!collapsed);
        addVaultButton.setVisible(!collapsed);
        addVaultButton.setManaged(!collapsed);

        sidebarFooterBox.setAlignment(collapsed ? Pos.CENTER : Pos.CENTER_LEFT);
        sidebarFooterBox.setFillWidth(!collapsed);
        generatorButton.getStyleClass().remove("sidebar-generator-btn-compact");
        if (collapsed) {
            generatorButton.getStyleClass().add("sidebar-generator-btn-compact");
        }
        generatorButton.setGraphic(SvgIcons.createUi("bolt", collapsed ? 18 : 16));
        generatorButton.setMaxWidth(collapsed ? Region.USE_PREF_SIZE : Double.MAX_VALUE);

        settingsButton.getStyleClass().remove("sidebar-settings-btn-compact");
        if (collapsed) {
            settingsButton.getStyleClass().add("sidebar-settings-btn-compact");
        }
        settingsButton.setGraphic(SvgIcons.createUi("cog", collapsed ? 18 : 16));
        settingsButton.setMaxWidth(collapsed ? Region.USE_PREF_SIZE : Double.MAX_VALUE);

        String toggleTip = i18n.get(collapsed ? "vaults.sidebar.expand" : "vaults.sidebar.collapse");
        sidebarToggleButton.setTooltip(new Tooltip(toggleTip));
        sidebarToggleButton.setAccessibleText(toggleTip);

        rebuildSidebarVaults();
    }

    private void rebuildSidebarVaults() {
        sidebarVaultsBox.getChildren().clear();

        List<VaultSessionStore.OpenVault> vaultsToRender = openVaults.isEmpty()
                ? List.of(new VaultSessionStore.OpenVault(vaultPath, true))
                : openVaults;

        long unlockedCount = vaultsToRender.stream().filter(VaultSessionStore.OpenVault::unlocked).count();
        boolean showLockAll = !sidebarCollapsed && unlockedCount > 1;
        lockAllButton.setVisible(showLockAll);
        lockAllButton.setManaged(showLockAll);

        if (sidebarCollapsed) {
            rebuildCompactRail();
            return;
        }

        for (VaultSessionStore.OpenVault entry : vaultsToRender) {
            boolean isActiveVault = entry.path().equals(vaultPath);
            boolean isExpanded = entry.unlocked() && expandedVaultPaths.contains(entry.path());
            String displayName = VaultSessionStore.formatDisplayName(entry, vaultsToRender);

            VBox vaultBlock = new VBox(2);
            vaultBlock.getStyleClass().add("sidebar-vault-block");
            if (isActiveVault) {
                vaultBlock.getStyleClass().add("sidebar-vault-block-active");
            }
            if (!entry.unlocked()) {
                vaultBlock.getStyleClass().add("sidebar-vault-locked");
            }

            Node stateIcon;
            if (!entry.unlocked()) {
                stateIcon = SvgIcons.createUi("lock-closed", 13);
            } else {
                stateIcon = SvgIcons.createUi(isExpanded ? "chevron-down" : "chevron-right", 13);
            }

            Node dbIcon = SvgIcons.createUi("database", 14);
            Label nameLabel = new Label(displayName);
            nameLabel.setTextOverrun(OverrunStyle.ELLIPSIS);
            nameLabel.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(nameLabel, Priority.ALWAYS);

            HBox btnContent = new HBox(7, stateIcon, dbIcon, nameLabel);
            btnContent.setAlignment(Pos.CENTER_LEFT);
            btnContent.setMaxWidth(Double.MAX_VALUE);

            Button vaultHeaderBtn = new Button();
            vaultHeaderBtn.setGraphic(btnContent);
            vaultHeaderBtn.getStyleClass().add("sidebar-vault-btn");
            vaultHeaderBtn.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(vaultHeaderBtn, Priority.ALWAYS);
            vaultHeaderBtn.setTooltip(new Tooltip(
                    entry.path() + "\n" + i18n.get(entry.unlocked() ? "vaults.state.unlocked" : "vaults.state.locked")
            ));
            vaultHeaderBtn.setAccessibleText(displayName);
            vaultHeaderBtn.setContextMenu(buildVaultContextMenu(entry, isActiveVault));
            vaultHeaderBtn.setOnAction(e -> handleVaultHeaderClick(entry));

            Button closeBtn = new Button();
            closeBtn.setGraphic(SvgIcons.createUi("x-mark", 11));
            closeBtn.getStyleClass().add("sidebar-vault-close");
            String closeTip = i18n.get("vaults.close.tooltip");
            closeBtn.setTooltip(new Tooltip(closeTip));
            closeBtn.setAccessibleText(closeTip);
            closeBtn.setOnAction(e -> actions.onCloseVault(entry.path()));

            HBox headerRow = new HBox(4, vaultHeaderBtn, closeBtn);
            headerRow.setAlignment(Pos.CENTER_LEFT);
            headerRow.getStyleClass().add("sidebar-vault-header");

            vaultBlock.getChildren().add(headerRow);

            if (isExpanded) {
                VBox groupsContainer = new VBox(4);
                groupsContainer.getStyleClass().add("sidebar-groups-list");

                if (isActiveVault) {
                    for (PasswordGroup group : vault.groups()) {
                        long count = vault.countForGroup(group.id());
                        groupsContainer.getChildren().add(buildGroupRowButton(entry.path(), group, count, true));
                    }
                    Button addGroupInlineBtn = new Button(i18n.get("vaults.sidebar.add_group"));
                    addGroupInlineBtn.setGraphic(SvgIcons.createUi("plus", 13));
                    addGroupInlineBtn.setGraphicTextGap(7);
                    addGroupInlineBtn.getStyleClass().add("sidebar-add-group-btn");
                    addGroupInlineBtn.setMaxWidth(Double.MAX_VALUE);
                    addGroupInlineBtn.setOnAction(e -> handleAddGroup());
                    groupsContainer.getChildren().add(addGroupInlineBtn);
                } else {
                    List<GroupSummary> remoteGroups = remoteVaultGroups.get(entry.path());
                    if (remoteGroups != null) {
                        for (GroupSummary summary : remoteGroups) {
                            groupsContainer.getChildren().add(
                                    buildGroupRowButton(entry.path(), summary.group(), summary.count(), false)
                            );
                        }
                    } else if (loadingVaultPaths.contains(entry.path())) {
                        Label loading = new Label(i18n.get("vaults.sidebar.loading"));
                        loading.getStyleClass().add("sidebar-hint-label");
                        groupsContainer.getChildren().add(loading);
                    } else if (failedVaultPaths.contains(entry.path())) {
                        Label err = new Label(i18n.get("vaults.sidebar.load_error"));
                        err.getStyleClass().add("error-label");
                        err.setPadding(new Insets(4, 8, 4, 8));
                        groupsContainer.getChildren().add(err);
                    } else {
                        triggerLoadRemoteVaultGroups(entry.path());
                        Label loading = new Label(i18n.get("vaults.sidebar.loading"));
                        loading.getStyleClass().add("sidebar-hint-label");
                        groupsContainer.getChildren().add(loading);
                    }
                }

                vaultBlock.getChildren().add(groupsContainer);
            }

            sidebarVaultsBox.getChildren().add(vaultBlock);
        }
    }

    private void rebuildCompactRail() {
        VBox railItems = new VBox(8);
        railItems.setAlignment(Pos.TOP_CENTER);

        for (PasswordGroup group : vault.groups()) {
            long count = vault.countForGroup(group.id());
            boolean isActive = group.id().equals(activeGroupId);
            String displayName = i18n.groupDisplayName(group);

            Button iconBtn = new Button();
            iconBtn.setGraphic(SvgIcons.createGroupIcon(group.icon(), 18, iconStore));
            iconBtn.getStyleClass().addAll("sidebar-group-btn", "sidebar-group-btn-compact");
            if (isActive) {
                iconBtn.getStyleClass().add("sidebar-group-btn-active");
            }
            iconBtn.setTooltip(new Tooltip(displayName + " (" + count + ")"));
            iconBtn.setAccessibleText(displayName);
            iconBtn.setContextMenu(buildGroupContextMenu(group));
            iconBtn.setOnAction(e -> selectActiveGroup(group.id()));
            railItems.getChildren().add(iconBtn);
        }

        Button addGroupCompact = new Button();
        addGroupCompact.setGraphic(SvgIcons.createUi("plus", 16));
        addGroupCompact.getStyleClass().addAll("sidebar-add-group-btn", "sidebar-group-btn-compact");
        String addTip = i18n.get("vaults.sidebar.add_group");
        addGroupCompact.setTooltip(new Tooltip(addTip));
        addGroupCompact.setAccessibleText(addTip);
        addGroupCompact.setOnAction(e -> handleAddGroup());
        railItems.getChildren().add(addGroupCompact);

        sidebarVaultsBox.getChildren().add(railItems);
    }

    private Button buildGroupRowButton(Path ownerVaultPath, PasswordGroup group, long count, boolean belongsToActiveVault) {
        boolean isActive = belongsToActiveVault && group.id().equals(activeGroupId);
        String displayName = i18n.groupDisplayName(group);

        Node iconNode = SvgIcons.createGroupIcon(group.icon(), 16, iconStore);

        Label nameLabel = new Label(displayName);
        nameLabel.getStyleClass().add("sidebar-group-name");
        nameLabel.setTextOverrun(OverrunStyle.ELLIPSIS);
        nameLabel.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(nameLabel, Priority.ALWAYS);

        Label countPill = new Label(String.valueOf(count));
        countPill.getStyleClass().add("sidebar-group-count");
        countPill.setMinWidth(Region.USE_PREF_SIZE);

        HBox rowContent = new HBox(9, iconNode, nameLabel, countPill);
        rowContent.setAlignment(Pos.CENTER_LEFT);
        rowContent.setMaxWidth(Double.MAX_VALUE);

        Button btn = new Button();
        btn.setGraphic(rowContent);
        btn.getStyleClass().add("sidebar-group-btn");
        if (isActive) {
            btn.getStyleClass().add("sidebar-group-btn-active");
        }
        btn.setMaxWidth(Double.MAX_VALUE);
        btn.setTooltip(new Tooltip(displayName + " (" + count + ")"));
        btn.setAccessibleText(displayName);

        if (belongsToActiveVault) {
            btn.setContextMenu(buildGroupContextMenu(group));
            btn.setOnAction(e -> selectActiveGroup(group.id()));
        } else {
            btn.setOnAction(e -> actions.onSelectVault(ownerVaultPath, group.id()));
        }
        return btn;
    }

    private void handleVaultHeaderClick(VaultSessionStore.OpenVault entry) {
        if (!entry.unlocked()) {
            actions.onSelectVault(entry.path(), null);
            return;
        }
        if (expandedVaultPaths.contains(entry.path())) {
            expandedVaultPaths.remove(entry.path());
        } else {
            expandedVaultPaths.add(entry.path());
            if (!entry.path().equals(vaultPath)
                    && !remoteVaultGroups.containsKey(entry.path())
                    && !loadingVaultPaths.contains(entry.path())) {
                triggerLoadRemoteVaultGroups(entry.path());
            }
        }
        rebuildSidebarVaults();
    }

    private void triggerLoadRemoteVaultGroups(Path targetPath) {
        loadingVaultPaths.add(targetPath);
        failedVaultPaths.remove(targetPath);
        actions.loadVaultGroups(targetPath).whenComplete((groups, error) -> Platform.runLater(() -> {
            if (closed) {
                return;
            }
            loadingVaultPaths.remove(targetPath);
            if (error != null || groups == null) {
                failedVaultPaths.add(targetPath);
            } else {
                remoteVaultGroups.put(targetPath, groups);
            }
            rebuildSidebarVaults();
        }));
    }

    private ContextMenu buildVaultContextMenu(VaultSessionStore.OpenVault entry, boolean isActive) {
        ContextMenu menu = new ContextMenu();
        if (entry.unlocked()) {
            if (!isActive) {
                MenuItem switchItem = new MenuItem(i18n.get("vaults.menu.unlock"));
                switchItem.setOnAction(e -> actions.onSelectVault(entry.path(), null));
                menu.getItems().add(switchItem);
            }
            MenuItem lockItem = new MenuItem(i18n.get("vaults.menu.lock"));
            lockItem.setOnAction(e -> {
                if (isActive) {
                    flushAndClose();
                }
                actions.onLockVault(entry.path());
            });
            menu.getItems().add(lockItem);
        } else {
            MenuItem unlockItem = new MenuItem(i18n.get("vaults.menu.unlock"));
            unlockItem.setOnAction(e -> actions.onSelectVault(entry.path(), null));
            menu.getItems().add(unlockItem);
        }
        MenuItem closeItem = new MenuItem(i18n.get("vaults.menu.close"));
        closeItem.setOnAction(e -> actions.onCloseVault(entry.path()));
        menu.getItems().add(closeItem);
        themeManager.applyToContextMenu(menu);
        return menu;
    }

    private ContextMenu buildGroupContextMenu(PasswordGroup group) {
        MenuItem changeIconItem = new MenuItem(i18n.get("group.menu.change_icon"));
        changeIconItem.setOnAction(e -> handleChangeGroupIcon(group));

        MenuItem renameItem = new MenuItem(i18n.get("group.menu.rename"));
        renameItem.setOnAction(e -> handleRenameGroup(group));

        MenuItem deleteItem = new MenuItem(i18n.get("group.menu.delete"));
        deleteItem.setDisable(vault.groups().size() <= 1);
        deleteItem.setOnAction(e -> handleDeleteGroup(group));

        ContextMenu menu = new ContextMenu(changeIconItem, renameItem, deleteItem);
        themeManager.applyToContextMenu(menu);
        return menu;
    }

    private void selectActiveGroup(String groupId) {
        if (groupId == null || vault.findGroup(groupId).isEmpty()) {
            return;
        }
        activeGroupId = groupId;
        selectedTag = "";
        updateActiveGroupHeader();
        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        quickUrlField.requestFocus();
    }

    private HBox buildTopBar() {
        activeGroupIconButton.getStyleClass().addAll("icon-only-button", "active-group-icon-frame");
        activeGroupIconButton.setMinSize(36, 36);
        activeGroupIconButton.setPrefSize(36, 36);
        activeGroupIconButton.setOnAction(e -> vault.findGroup(activeGroupId).ifPresent(this::handleChangeGroupIcon));

        activeGroupTitleLabel.getStyleClass().add("active-group-title");
        activeGroupTitleLabel.setTextOverrun(OverrunStyle.ELLIPSIS);
        activeGroupTitleLabel.setMinWidth(60);

        HBox activeGroupBox = new HBox(10, activeGroupIconButton, activeGroupTitleLabel);
        activeGroupBox.setAlignment(Pos.CENTER_LEFT);
        activeGroupBox.getStyleClass().add("active-group-header");

        Node searchIcon = SvgIcons.createUi("search", 14);
        searchIcon.getStyleClass().add("muted-icon");
        searchField.getStyleClass().add("search-input");
        searchField.setPrefWidth(220);
        searchField.setMinWidth(120);
        HBox.setHgrow(searchField, Priority.ALWAYS);
        searchField.textProperty().addListener((obs, oldVal, newVal) -> refreshTable());
        searchField.focusedProperty().addListener((obs, wasFocused, isFocused) -> {
            searchBox.getStyleClass().remove("search-box-focused");
            if (isFocused) {
                searchBox.getStyleClass().add("search-box-focused");
            }
        });

        searchBox.getChildren().setAll(searchIcon, searchField);
        searchBox.setAlignment(Pos.CENTER_LEFT);
        searchBox.getStyleClass().add("search-box");
        searchBox.setMaxWidth(320);
        HBox.setHgrow(searchBox, Priority.SOMETIMES);

        auditButton.setGraphic(SvgIcons.createUi("shield", 14));
        auditButton.setGraphicTextGap(6);
        auditButton.getStyleClass().add("secondary-button");
        auditButton.setMinWidth(Region.USE_PREF_SIZE);
        auditButton.setOnAction(e -> handleOpenAudit());

        importButton.setGraphic(SvgIcons.createUi("upload", 14));
        importButton.setGraphicTextGap(6);
        importButton.getStyleClass().add("secondary-button");
        importButton.setMinWidth(Region.USE_PREF_SIZE);
        importButton.setOnAction(e -> handleImportCsv());

        lockButton.setGraphic(SvgIcons.createUi("lock-closed", 14));
        lockButton.setGraphicTextGap(6);
        lockButton.getStyleClass().add("secondary-button");
        lockButton.setMinWidth(Region.USE_PREF_SIZE);
        lockButton.setOnAction(e -> {
            flushAndClose();
            actions.onLockVault(vaultPath);
        });

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox bar = new HBox(10,
                activeGroupBox,
                spacer,
                searchBox,
                auditButton,
                importButton,
                lockButton
        );
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("top-bar");
        return bar;
    }

    private void updateActiveGroupHeader() {
        Optional<PasswordGroup> active = vault.findGroup(activeGroupId);
        if (active.isEmpty() && !vault.groups().isEmpty()) {
            PasswordGroup first = vault.groups().getFirst();
            activeGroupId = first.id();
            active = Optional.of(first);
        }
        active.ifPresent(group -> {
            activeGroupIconButton.setGraphic(SvgIcons.createGroupIcon(group.icon(), 18, iconStore));
            String changeTip = i18n.get("group.menu.change_icon");
            activeGroupIconButton.setTooltip(new Tooltip(changeTip));
            activeGroupIconButton.setAccessibleText(changeTip);
            activeGroupTitleLabel.setText(i18n.groupDisplayName(group));
        });
    }

    private VBox buildWorkspaceBody() {
        HBox quickAddBar = buildQuickAddBar();

        tagFilterBar.getStyleClass().add("tag-bar");
        HBox.setHgrow(tagFilterBar, Priority.ALWAYS);

        clearSelectionButton.getStyleClass().add("row-action-button");
        clearSelectionButton.setOnAction(e -> clearSelection());
        deleteSelectedButton.getStyleClass().addAll("row-action-button", "danger-button");
        deleteSelectedButton.setOnAction(e -> handleDeleteSelectedEntries());
        selectionActionsBox.setAlignment(Pos.CENTER_RIGHT);
        selectionActionsBox.setMinWidth(Region.USE_PREF_SIZE);
        selectionActionsBox.setVisible(false);
        selectionActionsBox.setManaged(false);

        HBox filterRow = new HBox(8, tagFilterBar, selectionActionsBox);
        filterRow.setAlignment(Pos.CENTER_LEFT);

        configureTable();

        VBox body = new VBox(12, quickAddBar, filterRow, table);
        body.getStyleClass().add("workspace-body");
        VBox.setVgrow(table, Priority.ALWAYS);
        return body;
    }

    private HBox buildQuickAddBar() {
        HBox.setHgrow(quickUrlField, Priority.ALWAYS);
        quickUrlField.setMinWidth(140);
        HBox.setHgrow(quickUserField, Priority.SOMETIMES);
        quickUserField.setPrefWidth(160);
        quickUserField.setMinWidth(105);
        HBox.setHgrow(quickPassField, Priority.SOMETIMES);
        quickPassField.setPrefWidth(165);
        quickPassField.setMinWidth(105);
        HBox.setHgrow(quickTagsField, Priority.SOMETIMES);
        quickTagsField.setPrefWidth(150);
        quickTagsField.setMinWidth(100);

        quickAddButton.getStyleClass().add("primary-button");
        quickAddButton.setMinWidth(Region.USE_PREF_SIZE);
        quickAddButton.setOnAction(e -> handleQuickAdd());

        quickUrlField.setOnAction(e -> handleQuickAdd());
        quickUserField.setOnAction(e -> handleQuickAdd());
        quickPassField.setOnAction(e -> handleQuickAdd());
        quickTagsField.setOnAction(e -> handleQuickAdd());

        HBox bar = new HBox(8,
                quickUrlField,
                quickUserField,
                quickPassField,
                quickTagsField,
                quickAddButton
        );
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("quick-add-bar");
        return bar;
    }

    private void configureTable() {
        table.setItems(displayedEntries);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(tablePlaceholder);
        table.setOnSort(e -> lastSelectionAnchorIndex = -1);
        tablePlaceholder.getStyleClass().add("muted-label");

        selectAllCheckBox.setAllowIndeterminate(false);
        selectAllCheckBox.setOnAction(e -> {
            if (selectedEntryIds.size() == displayedEntries.size()) {
                clearSelection();
            } else {
                selectAllDisplayed();
            }
        });
        selectCol.setGraphic(selectAllCheckBox);
        selectCol.setSortable(false);
        selectCol.setResizable(false);
        selectCol.setReorderable(false);
        selectCol.setMinWidth(42);
        selectCol.setPrefWidth(42);
        selectCol.setMaxWidth(42);
        selectCol.getStyleClass().add("select-column");
        selectCol.setCellFactory(col -> new TableCell<>() {
            private final CheckBox checkBox = new CheckBox();

            {
                setAlignment(Pos.CENTER);
                checkBox.addEventFilter(MouseEvent.MOUSE_PRESSED, e -> lastCheckboxShiftDown = e.isShiftDown());
                checkBox.addEventFilter(KeyEvent.KEY_PRESSED, e -> lastCheckboxShiftDown = false);
                checkBox.setOnAction(e -> {
                    TableRow<PasswordEntry> row = getTableRow();
                    PasswordEntry entry = row != null ? row.getItem() : null;
                    if (entry == null) {
                        return;
                    }
                    boolean checked = checkBox.isSelected();
                    int rowIndex = getIndex();
                    if (lastCheckboxShiftDown
                            && lastSelectionAnchorIndex >= 0
                            && lastSelectionAnchorIndex < displayedEntries.size()
                            && rowIndex >= 0
                            && rowIndex < displayedEntries.size()) {
                        int start = Math.min(lastSelectionAnchorIndex, rowIndex);
                        int end = Math.max(lastSelectionAnchorIndex, rowIndex);
                        for (int i = start; i <= end; i++) {
                            String id = displayedEntries.get(i).id();
                            if (checked) {
                                selectedEntryIds.add(id);
                            } else {
                                selectedEntryIds.remove(id);
                            }
                        }
                        table.refresh();
                    } else {
                        if (checked) {
                            selectedEntryIds.add(entry.id());
                        } else {
                            selectedEntryIds.remove(entry.id());
                        }
                        updateRowCheckedStyle(row, entry);
                    }
                    lastSelectionAnchorIndex = rowIndex;
                    lastCheckboxShiftDown = false;
                    syncSelectionUi();
                });
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                if (empty || entry == null) {
                    setGraphic(null);
                    return;
                }
                checkBox.setSelected(selectedEntryIds.contains(entry.id()));
                setGraphic(checkBox);
            }
        });

        domainCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().domain()));
        domainCol.setMinWidth(140);
        domainCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setTooltip(null);
                    getStyleClass().remove("domain-cell");
                    return;
                }
                setText(item);
                if (!getStyleClass().contains("domain-cell")) {
                    getStyleClass().add("domain-cell");
                }
                PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                if (entry != null) {
                    StringBuilder tip = new StringBuilder();
                    if (!entry.url().isBlank()) {
                        tip.append(entry.url());
                    }
                    if (!entry.note().isBlank()) {
                        if (!tip.isEmpty()) {
                            tip.append('\n');
                        }
                        tip.append(entry.note());
                    }
                    setTooltip(tip.isEmpty() ? null : new Tooltip(tip.toString()));
                }
            }
        });

        userCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(
                data.getValue().username().isEmpty() ? "-" : data.getValue().username()
        ));
        userCol.setMinWidth(120);

        passCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().password()));
        passCol.setMinWidth(170);
        passCol.setCellFactory(col -> new TableCell<>() {
            private final Label valueLabel = new Label();
            private final Label breachBadge = new Label();
            private final Label dupBadge = new Label();
            private final Button toggleBtn = new Button();
            private final HBox box = new HBox(6, valueLabel, breachBadge, dupBadge, toggleBtn);

            {
                valueLabel.getStyleClass().add("mono-text");
                valueLabel.setTextOverrun(OverrunStyle.ELLIPSIS);
                valueLabel.setMinWidth(55);
                HBox.setHgrow(valueLabel, Priority.ALWAYS);
                valueLabel.setMaxWidth(Double.MAX_VALUE);

                breachBadge.getStyleClass().addAll("status-badge", "status-badge-danger");
                breachBadge.setMinWidth(Region.USE_PREF_SIZE);
                dupBadge.getStyleClass().addAll("status-badge", "status-badge-warning");
                dupBadge.setMinWidth(Region.USE_PREF_SIZE);

                toggleBtn.getStyleClass().addAll("row-action-button", "icon-action-button");
                toggleBtn.setOnAction(e -> {
                    PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                    if (entry != null) {
                        if (!revealedEntryIds.add(entry.id())) {
                            revealedEntryIds.remove(entry.id());
                        }
                        updatePasswordDisplay(entry);
                    }
                });
                box.setAlignment(Pos.CENTER_LEFT);
            }

            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                if (empty || entry == null) {
                    setGraphic(null);
                    return;
                }
                String revealText = i18n.get("table.action.reveal.tooltip");
                toggleBtn.setTooltip(new Tooltip(revealText));
                toggleBtn.setAccessibleText(revealText);
                updatePasswordDisplay(entry);
                updateAuditBadges(entry);
                setGraphic(box);
            }

            private void updatePasswordDisplay(PasswordEntry entry) {
                boolean visible = revealedEntryIds.contains(entry.id());
                valueLabel.setText(visible ? entry.password() : "••••••••••••");
                toggleBtn.setGraphic(SvgIcons.createUi(visible ? "eye-slash" : "eye", 14));
            }

            private void updateAuditBadges(PasswordEntry entry) {
                NumberFormat intFormat = NumberFormat.getIntegerInstance(i18n.locale());
                BreachResult breach = breachCache.get(PasswordAuditService.sha1Hex(entry.password()));
                boolean isCompromised = breach != null && breach.isCompromised();
                breachBadge.setVisible(isCompromised);
                breachBadge.setManaged(isCompromised);
                if (isCompromised) {
                    String countText = intFormat.format(breach.breachCount());
                    breachBadge.setText(i18n.get("audit.badge.compromised"));
                    breachBadge.setTooltip(new Tooltip(i18n.get("audit.badge.compromised.tooltip", countText)));
                } else {
                    breachBadge.setTooltip(null);
                }

                List<PasswordEntry> dupGroup = duplicateEntriesById.get(entry.id());
                boolean isDuplicate = dupGroup != null && dupGroup.size() >= 2;
                dupBadge.setVisible(isDuplicate);
                dupBadge.setManaged(isDuplicate);
                if (isDuplicate) {
                    String countText = intFormat.format(dupGroup.size());
                    dupBadge.setText(i18n.get("audit.badge.duplicate.short", countText));
                    String peers = PasswordAuditDialog.formatPeerSummary(entry, dupGroup);
                    dupBadge.setTooltip(new Tooltip(i18n.get("audit.badge.duplicate.tooltip", countText, peers)));
                } else {
                    dupBadge.setTooltip(null);
                }
            }
        });

        tagsCol.setCellValueFactory(data -> new ReadOnlyStringWrapper(
                data.getValue().tags().isEmpty()
                        ? ""
                        : "#" + String.join("  #", data.getValue().tags())
        ));
        tagsCol.setMinWidth(100);

        actionsCol.setMinWidth(152);
        actionsCol.setMaxWidth(168);
        actionsCol.setSortable(false);
        actionsCol.setCellFactory(col -> new TableCell<>() {
            private final Tooltip copyUserTooltip = new Tooltip();
            private final Tooltip copyPassTooltip = new Tooltip();
            private final Tooltip editTooltip = new Tooltip();
            private final Tooltip deleteTooltip = new Tooltip();
            private final Button copyUserBtn = createActionIconButton("user", copyUserTooltip, false);
            private final Button copyPassBtn = createActionIconButton("key", copyPassTooltip, false);
            private final Button editBtn = createActionIconButton("pencil-square", editTooltip, false);
            private final Button deleteBtn = createActionIconButton("trash", deleteTooltip, true);
            private final HBox box = new HBox(6, copyUserBtn, copyPassBtn, editBtn, deleteBtn);

            {
                box.setAlignment(Pos.CENTER_LEFT);

                copyUserBtn.setOnAction(e -> withRowEntry(entry -> {
                    copyToClipboard(entry.username(), false);
                    setStatus(i18n.get("status.copied.user"));
                }));
                copyPassBtn.setOnAction(e -> withRowEntry(entry -> {
                    copyToClipboard(entry.password(), true);
                    setStatus(i18n.get("status.copied.pass"));
                }));
                editBtn.setOnAction(e -> withRowEntry(VaultView.this::handleEditEntry));
                deleteBtn.setOnAction(e -> withRowEntry(VaultView.this::handleDeleteEntry));
            }

            private Button createActionIconButton(String iconName, Tooltip tooltip, boolean danger) {
                Button btn = new Button();
                btn.setGraphic(SvgIcons.create(iconName, 14));
                btn.setTooltip(tooltip);
                btn.getStyleClass().addAll("row-action-button", "icon-action-button");
                if (danger) {
                    btn.getStyleClass().add("danger-button");
                }
                return btn;
            }

            private void withRowEntry(java.util.function.Consumer<PasswordEntry> consumer) {
                PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                if (entry != null) {
                    consumer.accept(entry);
                }
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                PasswordEntry entry = getTableRow() != null ? getTableRow().getItem() : null;
                if (empty || entry == null) {
                    setGraphic(null);
                    return;
                }
                String copyUserText = i18n.get("table.action.copy_user.tooltip");
                copyUserTooltip.setText(copyUserText);
                copyUserBtn.setAccessibleText(copyUserText);
                copyUserBtn.setDisable(entry.username().isEmpty());

                String copyPassText = i18n.get("table.action.copy_pass.tooltip");
                copyPassTooltip.setText(copyPassText);
                copyPassBtn.setAccessibleText(copyPassText);

                String editText = i18n.get("table.action.edit.tooltip");
                editTooltip.setText(editText);
                editBtn.setAccessibleText(editText);

                String deleteText = i18n.get("table.action.delete.tooltip");
                deleteTooltip.setText(deleteText);
                deleteBtn.setAccessibleText(deleteText);
                setGraphic(box);
            }
        });

        table.setRowFactory(tv -> {
            TableRow<PasswordEntry> row = new TableRow<>() {
                @Override
                protected void updateItem(PasswordEntry item, boolean empty) {
                    super.updateItem(item, empty);
                    updateRowCheckedStyle(this, empty ? null : item);
                }
            };
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty() && !isInsideButtonBase(event.getTarget(), row)) {
                    handleEditEntry(row.getItem());
                }
            });
            return row;
        });

        table.addEventHandler(KeyEvent.KEY_PRESSED, event -> {
            if (event.getCode() == KeyCode.DELETE && !selectedEntryIds.isEmpty()) {
                handleDeleteSelectedEntries();
                event.consume();
            } else if (event.getCode() == KeyCode.ESCAPE && !selectedEntryIds.isEmpty()) {
                clearSelection();
                event.consume();
            } else if (event.isShortcutDown() && event.getCode() == KeyCode.A && !displayedEntries.isEmpty()) {
                selectAllDisplayed();
                event.consume();
            }
        });

        table.getColumns().setAll(List.of(selectCol, domainCol, userCol, passCol, tagsCol, actionsCol));
    }

    private HBox buildStatusBar() {
        statusLabel.getStyleClass().add("muted-label");
        countLabel.getStyleClass().add("muted-label");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox bar = new HBox(12, statusLabel, spacer, countLabel);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("status-bar");
        return bar;
    }

    private void refreshTextsAndView() {
        sidebarTitleLabel.setText(i18n.get("vaults.sidebar.title"));
        String toggleTip = i18n.get(sidebarCollapsed ? "vaults.sidebar.expand" : "vaults.sidebar.collapse");
        sidebarToggleButton.setTooltip(new Tooltip(toggleTip));
        sidebarToggleButton.setAccessibleText(toggleTip);

        openVaultMenuItem.setText(i18n.get("vaults.add.open"));
        createVaultMenuItem.setText(i18n.get("vaults.add.create"));
        String addVaultTip = i18n.get("vaults.add.tooltip");
        addVaultButton.setTooltip(new Tooltip(addVaultTip));
        addVaultButton.setAccessibleText(addVaultTip);
        lockAllButton.setText(i18n.get("vaults.lock_all"));
        String generatorTitle = i18n.get("generator.nav.label");
        generatorButton.setText(generatorTitle);
        generatorButton.setTooltip(new Tooltip(i18n.get("generator.nav.tooltip")));
        generatorButton.setAccessibleText(generatorTitle);
        String settingsTitle = i18n.get("settings.title");
        settingsButton.setText(settingsTitle);
        settingsButton.setTooltip(new Tooltip(settingsTitle));
        settingsButton.setAccessibleText(settingsTitle);

        searchField.setPromptText(i18n.get("toolbar.search.placeholder"));
        importButton.setText(i18n.get("toolbar.import"));
        lockButton.setText(i18n.get("toolbar.lock"));

        quickUrlField.setPromptText(i18n.get("quickadd.url.placeholder"));
        quickUserField.setPromptText(i18n.get("quickadd.username.placeholder"));
        quickPassField.setPromptText(i18n.get("quickadd.password.placeholder"));
        quickTagsField.setPromptText(i18n.get("quickadd.tags.placeholder"));
        quickAddButton.setText(i18n.get("quickadd.add"));

        selectAllCheckBox.setTooltip(new Tooltip(i18n.get("table.select_all.tooltip")));
        domainCol.setText(i18n.get("table.col.domain"));
        userCol.setText(i18n.get("table.col.username"));
        passCol.setText(i18n.get("table.col.password"));
        tagsCol.setText(i18n.get("table.col.tags"));
        actionsCol.setText(i18n.get("table.col.actions"));

        updateActiveGroupHeader();
        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        updateCountLabel();
    }

    private void handleChooseOpenVault() {
        FileChooser chooser = createVaultChooser();
        File selected = chooser.showOpenDialog(window());
        if (selected != null) {
            actions.onOpenOrCreateVault(selected.toPath().toAbsolutePath().normalize());
        }
    }

    private void handleChooseCreateVault() {
        FileChooser chooser = createVaultChooser();
        chooser.setInitialFileName("vault.phdb");
        File selected = chooser.showSaveDialog(window());
        if (selected != null) {
            Path chosen = selected.toPath().toAbsolutePath().normalize();
            if (!Files.exists(chosen) && !chosen.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".phdb")) {
                chosen = chosen.resolveSibling(chosen.getFileName() + ".phdb");
            }
            actions.onOpenOrCreateVault(chosen);
        }
    }

    private FileChooser createVaultChooser() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(i18n.get("auth.vault.chooser.title"));
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(i18n.get("auth.vault.filter"), "*.phdb"));
        Path parent = vaultPath.getParent();
        if (parent != null && Files.isDirectory(parent)) {
            chooser.setInitialDirectory(parent.toFile());
        }
        return chooser;
    }

    private void refreshTagsBar() {
        tagFilterBar.getChildren().clear();
        List<String> tags = vault.tagsForGroup(activeGroupId);
        if (!selectedTag.isEmpty() && tags.stream().noneMatch(t -> t.equalsIgnoreCase(selectedTag))) {
            selectedTag = "";
        }

        ToggleGroup toggleGroup = new ToggleGroup();

        ToggleButton allBtn = new ToggleButton(i18n.get("tags.all"));
        allBtn.getStyleClass().add("tag-chip");
        allBtn.setToggleGroup(toggleGroup);
        allBtn.setSelected(selectedTag.isEmpty());
        allBtn.setOnAction(e -> {
            selectedTag = "";
            allBtn.setSelected(true);
            refreshTable();
        });
        tagFilterBar.getChildren().add(allBtn);

        for (String tag : tags) {
            ToggleButton chip = new ToggleButton("#" + tag);
            chip.getStyleClass().add("tag-chip");
            chip.setToggleGroup(toggleGroup);
            chip.setSelected(tag.equalsIgnoreCase(selectedTag));
            chip.setOnAction(e -> {
                selectedTag = chip.isSelected() ? tag : "";
                if (selectedTag.isEmpty()) {
                    allBtn.setSelected(true);
                }
                refreshTable();
            });
            tagFilterBar.getChildren().add(chip);
        }
    }

    private void refreshTable() {
        refreshAuditIndicators();
        String query = searchField.getText();
        List<PasswordEntry> entries = vault.entriesForGroup(activeGroupId, selectedTag, query);
        Set<String> visibleIds = new HashSet<>(entries.size());
        for (PasswordEntry entry : entries) {
            visibleIds.add(entry.id());
        }
        selectedEntryIds.retainAll(visibleIds);
        lastSelectionAnchorIndex = -1;
        displayedEntries.setAll(entries);
        boolean isFiltered = !selectedTag.isEmpty() || (query != null && !query.isBlank());
        tablePlaceholder.setText(i18n.get(isFiltered ? "table.empty.filtered" : "table.empty"));
        syncSelectionUi();
        table.refresh();
    }

    private void refreshAuditIndicators() {
        List<PasswordEntry> allEntries = vault.entries();
        duplicateEntriesById = PasswordAuditService.buildDuplicateEntryMap(allEntries);

        int compromisedCount = 0;
        Set<String> affectedIds = new HashSet<>(duplicateEntriesById.keySet());
        for (PasswordEntry entry : allEntries) {
            BreachResult breach = breachCache.get(PasswordAuditService.sha1Hex(entry.password()));
            if (breach != null && breach.isCompromised()) {
                compromisedCount++;
                affectedIds.add(entry.id());
            }
        }

        int issueCount = affectedIds.size();
        auditButton.setText(issueCount > 0
                ? i18n.get("toolbar.audit.count", issueCount)
                : i18n.get("toolbar.audit"));
        String auditTip = i18n.get("toolbar.audit.tooltip");
        auditButton.setTooltip(new Tooltip(auditTip));
        auditButton.setAccessibleText(auditTip);
        auditButton.getStyleClass().removeAll("audit-button-danger", "audit-button-warning");
        if (compromisedCount > 0) {
            auditButton.getStyleClass().add("audit-button-danger");
        } else if (!duplicateEntriesById.isEmpty()) {
            auditButton.getStyleClass().add("audit-button-warning");
        }
    }

    private void handleOpenAudit() {
        PasswordAuditDialog.show(
                window(),
                i18n,
                themeManager,
                vault,
                auditService,
                breachCache,
                this::handleEditEntry,
                this::locateEntry,
                () -> {
                    refreshAuditIndicators();
                    table.refresh();
                }
        );
    }

    private void locateEntry(PasswordEntry entry) {
        if (entry == null) {
            return;
        }
        if (vault.findGroup(entry.groupId()).isPresent()) {
            activeGroupId = entry.groupId();
        }
        selectedTag = "";
        if (!searchField.getText().isEmpty()) {
            searchField.clear();
        }
        updateActiveGroupHeader();
        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        for (PasswordEntry displayed : displayedEntries) {
            if (displayed.id().equals(entry.id())) {
                table.getSelectionModel().select(displayed);
                table.scrollTo(displayed);
                table.requestFocus();
                break;
            }
        }
    }

    private void selectAllDisplayed() {
        for (PasswordEntry entry : displayedEntries) {
            selectedEntryIds.add(entry.id());
        }
        lastSelectionAnchorIndex = -1;
        syncSelectionUi();
        table.refresh();
    }

    private void clearSelection() {
        if (selectedEntryIds.isEmpty()) {
            return;
        }
        selectedEntryIds.clear();
        lastSelectionAnchorIndex = -1;
        syncSelectionUi();
        table.refresh();
    }

    private void syncSelectionUi() {
        int total = displayedEntries.size();
        int selected = selectedEntryIds.size();

        selectAllCheckBox.setDisable(total == 0);
        if (total == 0 || selected == 0) {
            selectAllCheckBox.setIndeterminate(false);
            selectAllCheckBox.setSelected(false);
        } else if (selected == total) {
            selectAllCheckBox.setIndeterminate(false);
            selectAllCheckBox.setSelected(true);
        } else {
            selectAllCheckBox.setIndeterminate(true);
            selectAllCheckBox.setSelected(false);
        }

        boolean hasSelection = selected > 0;
        clearSelectionButton.setText(i18n.get("selection.clear"));
        deleteSelectedButton.setText(i18n.get("selection.delete", selected));
        selectionActionsBox.setVisible(hasSelection);
        selectionActionsBox.setManaged(hasSelection);
    }

    private void updateRowCheckedStyle(TableRow<PasswordEntry> row, PasswordEntry entry) {
        if (row == null) {
            return;
        }
        boolean checked = entry != null && selectedEntryIds.contains(entry.id());
        if (checked) {
            if (!row.getStyleClass().contains("table-row-checked")) {
                row.getStyleClass().add("table-row-checked");
            }
        } else {
            row.getStyleClass().remove("table-row-checked");
        }
    }

    private void updateCountLabel() {
        countLabel.setText(i18n.get("status.count", vault.entries().size()));
    }

    private void handleQuickAdd() {
        String rawUrl = quickUrlField.getText() == null ? "" : quickUrlField.getText().trim();
        String domain = DomainNormalizer.extractDomain(rawUrl);
        if (domain.isBlank()) {
            setStatus(i18n.get("entry.error.domain_required"));
            quickUrlField.requestFocus();
            return;
        }
        String password = quickPassField.getText();
        if (password == null || password.isEmpty()) {
            setStatus(i18n.get("entry.error.password_required"));
            quickPassField.requestFocus();
            return;
        }
        String username = quickUserField.getText() == null ? "" : quickUserField.getText().trim();
        List<String> tags = DomainNormalizer.parseTags(quickTagsField.getText());

        PasswordEntry entry = PasswordEntry.create(activeGroupId, rawUrl, username, password, tags, "");
        VaultData.AddResult result = vault.addEntry(entry);

        quickUrlField.clear();
        quickUserField.clear();
        quickPassField.clear();
        quickTagsField.clear();
        quickUrlField.requestFocus();

        if (result.duplicateRemoved()) {
            setStatus(i18n.get("status.duplicate_removed", entry.domain()));
            return;
        }

        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        updateCountLabel();
        saveAsync();
        setStatus(i18n.get("status.added", entry.domain()));
    }

    private void handleEditEntry(PasswordEntry entry) {
        Dialog<PasswordEntry> dialog = new Dialog<>();
        dialog.setTitle(i18n.get("entry.dialog.edit.title"));
        dialog.initOwner(window());
        themeManager.applyToDialog(dialog);

        ButtonType saveType = new ButtonType(i18n.get("entry.dialog.save"), ButtonBar.ButtonData.OK_DONE);
        ButtonType cancelType = new ButtonType(i18n.get("entry.dialog.cancel"), ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().setAll(saveType, cancelType);

        ComboBox<PasswordGroup> groupBox = new ComboBox<>(FXCollections.observableArrayList(vault.groups()));
        groupBox.setConverter(new StringConverter<>() {
            @Override
            public String toString(PasswordGroup g) {
                return g == null ? "" : i18n.groupDisplayName(g);
            }

            @Override
            public PasswordGroup fromString(String s) {
                return null;
            }
        });
        vault.findGroup(entry.groupId()).ifPresent(groupBox::setValue);
        groupBox.setMaxWidth(Double.MAX_VALUE);

        TextField urlField = new TextField(entry.url().isEmpty() ? entry.domain() : entry.url());
        Label domainPreview = new Label(entry.domain());
        domainPreview.getStyleClass().add("domain-cell");
        urlField.textProperty().addListener((obs, o, n) -> domainPreview.setText(DomainNormalizer.extractDomain(n)));

        TextField userField = new TextField(entry.username());
        TextField passField = new TextField(entry.password());
        passField.getStyleClass().add("mono-text");
        Button genBtn = new Button();
        genBtn.setGraphic(SvgIcons.createUi("bolt", 14));
        genBtn.getStyleClass().add("icon-only-button");
        String genTip = i18n.get("quickadd.generate.tooltip");
        genBtn.setTooltip(new Tooltip(genTip));
        genBtn.setAccessibleText(genTip);
        genBtn.setOnAction(e -> passField.setText(PasswordGenerator.generate(PasswordGenerator.PasswordOptions.defaults())));
        HBox passRow = new HBox(6, passField, genBtn);
        HBox.setHgrow(passField, Priority.ALWAYS);

        TextField tagsField = new TextField(String.join(", ", entry.tags()));
        TextField noteField = new TextField(entry.note());
        Label warningLabel = new Label();
        warningLabel.getStyleClass().add("warning-label");
        warningLabel.setWrapText(true);
        warningLabel.setMaxWidth(420);
        warningLabel.setVisible(false);
        warningLabel.setManaged(false);
        Label errorLabel = new Label();
        errorLabel.getStyleClass().add("error-label");

        Runnable updatePasswordWarnings = () -> {
            String currentPass = passField.getText();
            if (currentPass == null || currentPass.isEmpty()) {
                warningLabel.setText("");
                warningLabel.setVisible(false);
                warningLabel.setManaged(false);
                return;
            }
            List<String> warnings = new ArrayList<>();
            BreachResult breach = breachCache.get(PasswordAuditService.sha1Hex(currentPass));
            if (breach != null && breach.isCompromised()) {
                String countStr = NumberFormat.getIntegerInstance(i18n.locale()).format(breach.breachCount());
                warnings.add(i18n.get("entry.warning.compromised", countStr));
            }
            List<PasswordEntry> peers = vault.entries().stream()
                    .filter(other -> !other.id().equals(entry.id()) && currentPass.equals(other.password()))
                    .toList();
            if (!peers.isEmpty()) {
                String peerSummary = PasswordAuditDialog.formatPeerSummary(entry, peers);
                warnings.add(i18n.get("entry.warning.duplicate", peers.size(), peerSummary));
            }
            boolean hasWarnings = !warnings.isEmpty();
            warningLabel.setText(String.join("\n", warnings));
            warningLabel.setVisible(hasWarnings);
            warningLabel.setManaged(hasWarnings);
        };
        passField.textProperty().addListener((obs, o, n) -> updatePasswordWarnings.run());
        updatePasswordWarnings.run();

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(10);
        grid.setPadding(new Insets(12));
        grid.addRow(0, new Label(i18n.get("entry.dialog.group")), groupBox);
        grid.addRow(1, new Label(i18n.get("entry.dialog.url")), urlField);
        grid.addRow(2, new Label(i18n.get("entry.dialog.domain_preview")), domainPreview);
        grid.addRow(3, new Label(i18n.get("entry.dialog.username")), userField);
        grid.addRow(4, new Label(i18n.get("entry.dialog.password")), passRow);
        grid.addRow(5, new Label(i18n.get("entry.dialog.tags")), tagsField);
        grid.addRow(6, new Label(i18n.get("entry.dialog.note")), noteField);
        grid.add(warningLabel, 0, 7, 2, 1);
        grid.add(errorLabel, 0, 8, 2, 1);
        urlField.setPrefWidth(320);

        dialog.getDialogPane().setContent(grid);

        Button saveButton = (Button) dialog.getDialogPane().lookupButton(saveType);
        saveButton.getStyleClass().add("primary-button");
        Button cancelButton = (Button) dialog.getDialogPane().lookupButton(cancelType);
        cancelButton.getStyleClass().add("secondary-button");

        saveButton.addEventFilter(javafx.event.ActionEvent.ACTION, event -> {
            String domain = DomainNormalizer.extractDomain(urlField.getText());
            if (domain.isBlank()) {
                errorLabel.setText(i18n.get("entry.error.domain_required"));
                event.consume();
                return;
            }
            if (passField.getText() == null || passField.getText().isEmpty()) {
                errorLabel.setText(i18n.get("entry.error.password_required"));
                event.consume();
            }
        });

        dialog.setResultConverter(btn -> {
            if (btn != saveType) {
                return null;
            }
            PasswordGroup chosenGroup = groupBox.getValue();
            String groupId = chosenGroup != null ? chosenGroup.id() : entry.groupId();
            String rawUrl = urlField.getText().trim();
            return new PasswordEntry(
                    entry.id(),
                    groupId,
                    DomainNormalizer.extractDomain(rawUrl),
                    rawUrl,
                    userField.getText(),
                    passField.getText(),
                    DomainNormalizer.parseTags(tagsField.getText()),
                    noteField.getText(),
                    entry.createdAt(),
                    System.currentTimeMillis()
            );
        });

        dialog.showAndWait().ifPresent(updated -> {
            VaultData.UpdateResult result = vault.updateEntry(entry.id(), updated);
            rebuildSidebarVaults();
            refreshTagsBar();
            refreshTable();
            updateCountLabel();
            saveAsync();
            if (result.duplicateRemoved()) {
                setStatus(i18n.get("status.duplicate_removed", updated.domain()));
            } else {
                setStatus(i18n.get("status.updated", updated.domain()));
            }
        });
    }

    private void handleDeleteEntry(PasswordEntry entry) {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.initOwner(window());
        themeManager.applyToDialog(confirm);
        confirm.setTitle(i18n.get("entry.delete.confirm.title"));
        confirm.setHeaderText(i18n.get("entry.delete.confirm.header", entry.domain()));
        confirm.setContentText(i18n.get("entry.delete.confirm.content"));
        confirm.showAndWait()
                .filter(btn -> btn == ButtonType.OK)
                .ifPresent(btn -> {
                    vault.deleteEntry(entry.id());
                    revealedEntryIds.remove(entry.id());
                    selectedEntryIds.remove(entry.id());
                    rebuildSidebarVaults();
                    refreshTagsBar();
                    refreshTable();
                    updateCountLabel();
                    saveAsync();
                    setStatus(i18n.get("status.deleted", entry.domain()));
                });
    }

    private void handleDeleteSelectedEntries() {
        if (selectedEntryIds.isEmpty()) {
            return;
        }
        List<PasswordEntry> toDelete = displayedEntries.stream()
                .filter(entry -> selectedEntryIds.contains(entry.id()))
                .toList();
        if (toDelete.isEmpty()) {
            clearSelection();
            return;
        }
        if (toDelete.size() == 1) {
            handleDeleteEntry(toDelete.getFirst());
            return;
        }

        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.initOwner(window());
        themeManager.applyToDialog(confirm);
        confirm.setTitle(i18n.get("entry.delete_selected.confirm.title"));
        confirm.setHeaderText(i18n.get("entry.delete_selected.confirm.header", toDelete.size()));
        confirm.setContentText(i18n.get("entry.delete.confirm.content"));
        confirm.showAndWait()
                .filter(btn -> btn == ButtonType.OK)
                .ifPresent(btn -> {
                    List<String> ids = toDelete.stream().map(PasswordEntry::id).toList();
                    int removed = vault.deleteEntries(ids);
                    ids.forEach(revealedEntryIds::remove);
                    ids.forEach(selectedEntryIds::remove);
                    rebuildSidebarVaults();
                    refreshTagsBar();
                    refreshTable();
                    updateCountLabel();
                    if (removed > 0) {
                        saveAsync();
                    }
                    setStatus(i18n.get("status.deleted_multiple", removed));
                });
    }

    private void handleAddGroup() {
        GroupEditorDialog.showAddGroup(window(), i18n, themeManager, iconStore)
                .ifPresent(res -> {
                    PasswordGroup created = vault.addGroup(res.name(), res.iconRef());
                    activeGroupId = created.id();
                    selectedTag = "";
                    expandedVaultPaths.add(vaultPath);
                    updateActiveGroupHeader();
                    rebuildSidebarVaults();
                    refreshTagsBar();
                    refreshTable();
                    saveAsync();
                    setStatus(i18n.get("status.group.added", i18n.groupDisplayName(created)));
                });
    }

    private void handleChangeGroupIcon(PasswordGroup group) {
        String displayName = i18n.groupDisplayName(group);
        GroupEditorDialog.showChangeIcon(window(), i18n, themeManager, iconStore, displayName, group.icon())
                .ifPresent(newIcon -> {
                    PasswordGroup updated = vault.updateGroupIcon(group.id(), newIcon);
                    updateActiveGroupHeader();
                    rebuildSidebarVaults();
                    saveAsync();
                    setStatus(i18n.get("status.group.icon_updated", i18n.groupDisplayName(updated)));
                });
    }

    private void handleRenameGroup(PasswordGroup group) {
        TextInputDialog dialog = new TextInputDialog(i18n.groupDisplayName(group));
        dialog.initOwner(window());
        themeManager.applyToDialog(dialog);
        dialog.setTitle(i18n.get("group.dialog.rename.title"));
        dialog.setHeaderText(i18n.get("group.dialog.rename.header"));
        dialog.setContentText(i18n.get("group.dialog.name.label"));
        dialog.showAndWait()
                .map(String::trim)
                .filter(name -> !name.isEmpty())
                .ifPresent(name -> {
                    PasswordGroup renamed = vault.renameGroup(group.id(), name);
                    updateActiveGroupHeader();
                    rebuildSidebarVaults();
                    saveAsync();
                    setStatus(i18n.get("status.group.renamed", i18n.groupDisplayName(renamed)));
                });
    }

    private void handleDeleteGroup(PasswordGroup group) {
        if (vault.groups().size() <= 1) {
            setStatus(i18n.get("group.error.last"));
            return;
        }
        String displayName = i18n.groupDisplayName(group);
        long count = vault.countForGroup(group.id());

        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.initOwner(window());
        themeManager.applyToDialog(alert);
        alert.setTitle(i18n.get("group.dialog.delete.title"));

        if (count == 0) {
            alert.setHeaderText(i18n.get("group.dialog.delete.empty", displayName));
            alert.showAndWait()
                    .filter(btn -> btn == ButtonType.OK)
                    .ifPresent(btn -> applyGroupDelete(group, true, displayName));
            return;
        }

        ButtonType moveBtn = new ButtonType(i18n.get("group.dialog.delete.move"));
        ButtonType removeBtn = new ButtonType(i18n.get("group.dialog.delete.remove"));
        ButtonType cancelBtn = new ButtonType(i18n.get("entry.dialog.cancel"), ButtonBar.ButtonData.CANCEL_CLOSE);
        alert.setHeaderText(i18n.get("group.dialog.delete.header", displayName));
        alert.setContentText(i18n.get("group.dialog.delete.content.regexp", displayName, count));
        alert.getButtonTypes().setAll(moveBtn, removeBtn, cancelBtn);

        alert.showAndWait().ifPresent(chosen -> {
            if (chosen == moveBtn) {
                applyGroupDelete(group, false, displayName);
            } else if (chosen == removeBtn) {
                applyGroupDelete(group, true, displayName);
            }
        });
    }

    private void applyGroupDelete(PasswordGroup group, boolean deleteEntries, String displayName) {
        vault.deleteGroup(group.id(), deleteEntries);
        if (activeGroupId.equals(group.id())) {
            activeGroupId = vault.groups().getFirst().id();
            selectedTag = "";
        }
        updateActiveGroupHeader();
        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        updateCountLabel();
        saveAsync();
        setStatus(i18n.get("status.group.deleted", displayName));
    }

    private void handleImportCsv() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(i18n.get("import.chooser.title"));
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter(i18n.get("import.chooser.filter"), "*.csv", "*.txt")
        );
        Path samplesDir = Path.of("samples").toAbsolutePath();
        if (Files.isDirectory(samplesDir)) {
            chooser.setInitialDirectory(samplesDir.toFile());
        }
        File file = chooser.showOpenDialog(window());
        if (file == null) {
            return;
        }

        CsvImportResult parsed;
        try {
            parsed = csvImporter.importFile(file.toPath());
        } catch (Exception e) {
            setStatus(i18n.get("import.error", e.getMessage()));
            return;
        }

        if (parsed.records().isEmpty()) {
            setStatus(i18n.get("import.empty"));
            return;
        }

        Optional<ImportOptions> options = showImportOptionsDialog(file.getName(), parsed.records().size());
        if (options.isEmpty()) {
            return;
        }

        ImportOptions opts = options.get();
        int importedCount = 0;
        int duplicateCount = 0;

        for (CsvImportResult.ImportedRecord rec : parsed.records()) {
            String targetGroupId = opts.autoAssignGroups()
                    ? resolveAutoGroupId(rec.url().isEmpty() ? rec.domain() : rec.url())
                    : activeGroupId;
            List<String> mergedTags = new ArrayList<>(rec.tags());
            mergedTags.addAll(opts.extraTags());

            PasswordEntry entry = PasswordEntry.create(
                    targetGroupId,
                    rec.url().isEmpty() ? rec.domain() : rec.url(),
                    rec.username(),
                    rec.password(),
                    mergedTags,
                    rec.note()
            );
            VaultData.AddResult res = vault.addEntry(entry);
            if (res.added()) {
                importedCount++;
            } else if (res.duplicateRemoved()) {
                duplicateCount++;
            }
        }

        rebuildSidebarVaults();
        refreshTagsBar();
        refreshTable();
        updateCountLabel();
        if (importedCount > 0) {
            saveAsync();
        }
        setStatus(i18n.get("status.imported", importedCount, duplicateCount, parsed.skippedRows()));
    }

    private String resolveAutoGroupId(String rawUrl) {
        String classified = DomainNormalizer.classifyGroupId(rawUrl);
        return vault.findGroup(classified).isPresent() ? classified : activeGroupId;
    }

    private Optional<ImportOptions> showImportOptionsDialog(String fileName, int recordCount) {
        Dialog<ImportOptions> dialog = new Dialog<>();
        dialog.initOwner(window());
        themeManager.applyToDialog(dialog);
        dialog.setTitle(i18n.get("import.dialog.title"));
        dialog.setHeaderText(i18n.get("import.dialog.header", recordCount, fileName));

        ButtonType importBtn = new ButtonType(i18n.get("import.dialog.confirm"), ButtonBar.ButtonData.OK_DONE);
        ButtonType cancelBtn = new ButtonType(i18n.get("entry.dialog.cancel"), ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().setAll(importBtn, cancelBtn);

        String activeGroupName = vault.findGroup(activeGroupId)
                .map(i18n::groupDisplayName)
                .orElse(activeGroupId);

        ToggleGroup modeGroup = new ToggleGroup();
        RadioButton currentRadio = new RadioButton(i18n.get("import.dialog.mode.current", activeGroupName));
        currentRadio.setToggleGroup(modeGroup);
        currentRadio.setSelected(true);

        RadioButton autoRadio = new RadioButton(i18n.get("import.dialog.mode.auto"));
        autoRadio.setToggleGroup(modeGroup);

        Label tagsLabel = new Label(i18n.get("import.dialog.extra_tags"));
        TextField extraTagsField = new TextField();
        extraTagsField.setPromptText(i18n.get("quickadd.tags.placeholder"));

        VBox content = new VBox(10, currentRadio, autoRadio, tagsLabel, extraTagsField);
        content.setPadding(new Insets(10));
        dialog.getDialogPane().setContent(content);

        Button okButton = (Button) dialog.getDialogPane().lookupButton(importBtn);
        okButton.getStyleClass().add("primary-button");
        Button cancelButton = (Button) dialog.getDialogPane().lookupButton(cancelBtn);
        cancelButton.getStyleClass().add("secondary-button");

        dialog.setResultConverter(btn -> {
            if (btn != importBtn) {
                return null;
            }
            return new ImportOptions(autoRadio.isSelected(), DomainNormalizer.parseTags(extraTagsField.getText()));
        });
        return dialog.showAndWait();
    }

    private void copyToClipboard(String value, boolean autoClear) {
        ClipboardContent content = new ClipboardContent();
        content.putString(value);
        Clipboard.getSystemClipboard().setContent(content);

        if (!autoClear) {
            return;
        }
        if (pendingClipboardClear != null) {
            pendingClipboardClear.cancel(false);
        }
        pendingClipboardClear = clipboardScheduler.schedule(() -> Platform.runLater(() -> {
            Clipboard cb = Clipboard.getSystemClipboard();
            if (cb.hasString() && value.equals(cb.getString())) {
                cb.clear();
            }
        }), CLIPBOARD_CLEAR_SECONDS, TimeUnit.SECONDS);
    }

    private void saveAsync() {
        if (closed) {
            return;
        }
        VaultData snapshot = new VaultData(vault.groups(), vault.entries());
        saveExecutor.execute(() -> {
            try {
                storage.save(vaultPath, snapshot, masterPassword, algorithmId);
            } catch (Exception e) {
                Platform.runLater(() -> setStatus(i18n.get("status.save.error", e.getMessage())));
            }
        });
    }

    private void setStatus(String message) {
        statusLabel.setText(message);
    }

    private Window window() {
        return getScene() != null ? getScene().getWindow() : null;
    }

    public interface VaultActions {
        void onSelectVault(Path vaultPath, String targetGroupId);

        void onOpenOrCreateVault(Path vaultPath);

        void onLockVault(Path vaultPath);

        void onLockAllVaults();

        void onCloseVault(Path vaultPath);

        CompletableFuture<List<GroupSummary>> loadVaultGroups(Path vaultPath);

        default void onOpenGenerator(Consumer<String> onApplyPassword) {
        }
    }

    public record GroupSummary(PasswordGroup group, long count) {
    }

    private record ImportOptions(boolean autoAssignGroups, List<String> extraTags) {
    }
}
