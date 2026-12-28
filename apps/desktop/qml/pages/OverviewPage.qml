import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})
    property bool isScanning: false
    signal runScanClicked()
    signal findingSelected(string findingId)

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Overview")
    Accessible.description: qsTr("System health summary, findings, recent activity, and scan action")

    ColumnLayout {
        width: page.availableWidth
        spacing: 16

        Label {
            text: qsTr("Overview — %1").arg(page.viewModel.system_name || qsTr("Unavailable"))
            font.pixelSize: 24
            font.bold: true
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Overview")
        }

        HealthSummary {
            Layout.fillWidth: true
            findingsTotal: page.viewModel.findings_total || 0
            highOrCriticalTotal: page.viewModel.high_or_critical_total || 0
            unknownChecksTotal: page.viewModel.unknown_checks_total || 0
            lastScanLabel: page.viewModel.last_scan_label || qsTr("No scans completed yet")
        }

        Label {
            visible: Boolean(page.viewModel.has_incomplete_checks)
            text: qsTr("Some checks were skipped or inconclusive; Linux Doctor never treats unknown checks as healthy.")
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }

        Button {
            text: page.isScanning ? qsTr("Scan running…") : qsTr("Run diagnostic scan")
            enabled: !page.isScanning
            activeFocusOnTab: true
            onClicked: page.runScanClicked()
            Accessible.name: qsTr("Run diagnostic scan")
        }

        FindingList {
            Layout.fillWidth: true
            findings: page.viewModel.recent_findings || []
            onFindingClicked: function(id) { page.findingSelected(id) }
        }

        RecentActivity {
            Layout.fillWidth: true
            items: page.viewModel.recent_activity || []
        }
    }
}
