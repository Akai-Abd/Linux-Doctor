import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    property bool isScanning: false
    readonly property bool scanActive: page.isScanning || Boolean(page.viewModel.can_cancel)
    property var userSelectedCategories: null
    readonly property var selectedCategories: page.userSelectedCategories !== null
        ? page.userSelectedCategories
        : (page.viewModel.available_categories || []).slice()
    readonly property bool categoriesInitialized: page.userSelectedCategories !== null
        || (page.viewModel.available_categories || []).length > 0
    readonly property bool hasSelectedCategory: page.selectedCategories.length > 0
    signal startScanClicked(var categories)
    signal cancelScanClicked()

    function updateCategory(category, enabled) {
        var next = page.selectedCategories.slice()
        var idx = next.indexOf(category)
        if (enabled && idx < 0) {
            next.push(category)
        } else if (!enabled && idx >= 0) {
            next.splice(idx, 1)
        }
        page.userSelectedCategories = next
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Diagnostics")
    Accessible.description: qsTr("Start scoped read-only scans, track progress, cancel safely, and view scan history")

    ColumnLayout {
        width: page.availableWidth
        spacing: 16

        Label {
            text: qsTr("Diagnostics")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Diagnostics")
        }

        Frame {
            Layout.fillWidth: true
            padding: 14
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            contentItem: ColumnLayout {
                spacing: 8
                Label {
                    text: qsTr("SCAN CATEGORIES")
                    font.pixelSize: 11
                    font.bold: true
                    font.letterSpacing: 0.6
                    color: page.theme ? page.theme.textMuted : palette.windowText
                }
                CategoryGrid {
                    Layout.fillWidth: true
                    theme: page.theme
                    categories: page.viewModel.available_categories || []
                    selectedCategories: page.selectedCategories
                    onCategoryToggled: function(category, enabled) { page.updateCategory(category, enabled) }
                }
                Label {
                    visible: page.categoriesInitialized && !page.hasSelectedCategory
                    text: qsTr("Select at least one category to run a diagnostic scan.")
                    font.pixelSize: 12
                    color: page.theme ? page.theme.warningText : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }

        ScanControls {
            theme: page.theme
            isScanning: page.scanActive
            canCancel: page.scanActive
            canStart: !page.categoriesInitialized || page.hasSelectedCategory
            onStartRequested: page.startScanClicked(page.selectedCategories)
            onCancelRequested: page.cancelScanClicked()
        }

        ScanProgress {
            Layout.fillWidth: true
            theme: page.theme
            running: page.scanActive
            progress: page.isScanning
                ? ({ mode: "indeterminate", label: qsTr("Running diagnostic scan…") })
                : (page.viewModel.progress || ({ mode: "indeterminate", label: "Ready" }))
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 8
            Label {
                text: qsTr("SCAN HISTORY")
                font.pixelSize: 11
                font.bold: true
                font.letterSpacing: 0.6
                color: page.theme ? page.theme.textMuted : palette.windowText
            }
            Label {
                visible: !(page.viewModel.scan_history && page.viewModel.scan_history.length > 0)
                text: qsTr("No scans recorded yet.")
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
            }
            Repeater {
                model: page.viewModel.scan_history || []
                Frame {
                    required property var modelData
                    Layout.fillWidth: true
                    padding: 12
                    background: Rectangle {
                        color: page.theme ? page.theme.bgCard : palette.base
                        border.color: page.theme ? page.theme.border : palette.mid
                        border.width: 1
                        radius: page.theme ? page.theme.radiusMd : 8
                    }
                    contentItem: ColumnLayout {
                        spacing: 2
                        Label {
                            text: qsTr("%1 • Collectors: %2/%3 • Findings: %4 • Errors: %5")
                                .arg(modelData.status_label || "")
                                .arg(modelData.collectors_completed || 0)
                                .arg(modelData.collectors_total || 0)
                                .arg(modelData.findings_total || 0)
                                .arg(modelData.errors_total || 0)
                            font.pixelSize: 13
                            font.bold: true
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Label {
                            visible: Boolean(modelData.started_at)
                            text: qsTr("Started: %1").arg(modelData.started_at ? Qt.formatDateTime(new Date(modelData.started_at), "yyyy-MM-dd HH:mm:ss") : "")
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textMuted : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }
                }
            }
        }
    }
}
