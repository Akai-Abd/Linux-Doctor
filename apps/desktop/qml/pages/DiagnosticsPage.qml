import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})
    signal startScanClicked(var categories)
    signal cancelScanClicked()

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
        }

        ScanControls {
            canCancel: Boolean(page.viewModel.can_cancel)
            onStartRequested: page.startScanClicked(page.viewModel.available_categories || [])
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
                Label { text: qsTr("%1 • Findings: %2 • Errors: %3").arg(modelData.status_label || "").arg(modelData.findings_total || 0).arg(modelData.errors_total || 0) }
            }
        }
    }
}
