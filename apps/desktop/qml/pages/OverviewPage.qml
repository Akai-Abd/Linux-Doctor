import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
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
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Overview")
        }

        HealthSummary {
            Layout.fillWidth: true
            theme: page.theme
            findingsTotal: page.viewModel.findings_total || 0
            highOrCriticalTotal: page.viewModel.high_or_critical_total || 0
            unknownChecksTotal: page.viewModel.unknown_checks_total || 0
            lastScanLabel: page.viewModel.last_scan_label || qsTr("No scans completed yet")
        }

        Frame {
            visible: Boolean(page.viewModel.has_incomplete_checks)
            Layout.fillWidth: true
            padding: 10
            background: Rectangle {
                color: page.theme ? page.theme.warningBg : palette.alternateBase
                border.color: page.theme ? page.theme.warningBorder : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: qsTr("[!] Some checks were skipped or inconclusive; Linux Doctor never treats unknown checks as healthy.")
                font.pixelSize: 12
                color: page.theme ? page.theme.warningText : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        Button {
            id: scanBtn
            text: page.isScanning ? qsTr("Scan running…") : qsTr("Run diagnostic scan")
            enabled: !page.isScanning
            activeFocusOnTab: true
            implicitHeight: 36
            leftPadding: 16
            rightPadding: 16
            onClicked: page.runScanClicked()
            background: Rectangle {
                radius: page.theme ? page.theme.radiusSm : 6
                color: scanBtn.enabled
                    ? (scanBtn.hovered ? (page.theme ? page.theme.accentHover : palette.highlight) : (page.theme ? page.theme.accent : palette.highlight))
                    : (page.theme ? page.theme.bgSubtle : palette.mid)
                border.color: scanBtn.visualFocus ? (page.theme ? page.theme.accentCyan : palette.highlight) : "transparent"
                border.width: scanBtn.visualFocus ? 2 : 0
            }
            contentItem: Label {
                text: scanBtn.text
                font.pixelSize: 13
                font.weight: Font.DemiBold
                color: scanBtn.enabled
                    ? (page.theme ? page.theme.accentText : palette.highlightedText)
                    : (page.theme ? page.theme.textMuted : palette.windowText)
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
            Accessible.name: qsTr("Run diagnostic scan")
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 8
            Label {
                text: qsTr("DIAGNOSTIC FINDINGS")
                font.pixelSize: 11
                font.bold: true
                font.letterSpacing: 0.6
                color: page.theme ? page.theme.textMuted : palette.windowText
            }
            FindingList {
                Layout.fillWidth: true
                theme: page.theme
                findings: page.viewModel.recent_findings || []
                onFindingClicked: function(id) { page.findingSelected(id) }
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 8
            Label {
                text: qsTr("RECENT ACTIVITY")
                font.pixelSize: 11
                font.bold: true
                font.letterSpacing: 0.6
                color: page.theme ? page.theme.textMuted : palette.windowText
            }
            RecentActivity {
                Layout.fillWidth: true
                theme: page.theme
                items: page.viewModel.recent_activity || []
            }
        }
    }
}
