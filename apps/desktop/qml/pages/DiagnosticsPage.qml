import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})
    property var selectedCategories: []
    property bool categoriesInitialized: false
    signal startScanClicked(var categories)
    signal cancelScanClicked()

    function syncDefaultCategories() {
        var avail = page.viewModel.available_categories || []
        if (!page.categoriesInitialized && avail.length > 0) {
            page.selectedCategories = avail.slice()
            page.categoriesInitialized = true
        }
    }

    function updateCategory(category, enabled) {
        var next = page.selectedCategories.slice()
        var idx = next.indexOf(category)
        if (enabled && idx < 0) {
            next.push(category)
        } else if (!enabled && idx >= 0) {
            next.splice(idx, 1)
        }
        page.selectedCategories = next
    }

    onViewModelChanged: syncDefaultCategories()
    Component.onCompleted: syncDefaultCategories()

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Diagnostics")
    Accessible.description: qsTr("Start scoped read-only scans, track progress, cancel safely, and view scan history")

    ColumnLayout {
        width: page.availableWidth
        spacing: 16

        Label { text: qsTr("Diagnostics"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Diagnostics") }

        CategoryGrid {
            Layout.fillWidth: true
            categories: page.viewModel.available_categories || []
            selectedCategories: page.selectedCategories
            onCategoryToggled: function(category, enabled) { page.updateCategory(category, enabled) }
        }

        ScanControls {
            canCancel: Boolean(page.viewModel.can_cancel)
            onStartRequested: page.startScanClicked(page.selectedCategories)
            onCancelRequested: page.cancelScanClicked()
        }

        ScanProgress {
            Layout.fillWidth: true
            running: Boolean(page.viewModel.can_cancel)
            progress: page.viewModel.progress || ({ mode: "indeterminate", label: "Ready" })
        }

        Label { text: qsTr("Scan history"); font.bold: true }
        Repeater {
            model: page.viewModel.scan_history || []
            Frame {
                Layout.fillWidth: true
                contentItem: Label { text: qsTr("%1 • Findings: %2 • Errors: %3").arg(modelData.status_label || "").arg(modelData.findings_total || 0).arg(modelData.errors_total || 0) }
            }
        }
    }
}
