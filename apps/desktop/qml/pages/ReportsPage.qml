import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    property var reportPreview: ({})
    readonly property bool hasPreview: Boolean(page.reportPreview && page.reportPreview.scan_id)
    signal exportClicked()

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Reports")
    Accessible.description: qsTr("Preview automatically redacted diagnostic reports before exporting or sharing")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Reports")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Reports")
        }

        Frame {
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: ColumnLayout {
                spacing: 4
                Label {
                    text: page.viewModel.redaction_summary || ""
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    text: page.viewModel.auto_upload_enabled ? qsTr("Opt-in upload enabled") : qsTr("Automatic upload is disabled (offline-first default).")
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                }
            }
        }

        RowLayout {
            spacing: 12
            Button {
                text: qsTr("Export redacted preview")
                activeFocusOnTab: true
                enabled: Boolean(page.viewModel.preview)
                implicitHeight: 36
                leftPadding: 16
                rightPadding: 16
                onClicked: page.exportClicked()
                background: Rectangle {
                    radius: page.theme ? page.theme.radiusSm : 6
                    color: parent.enabled
                        ? (parent.hovered ? (page.theme ? page.theme.accentHover : palette.highlight) : (page.theme ? page.theme.accent : palette.highlight))
                        : (page.theme ? page.theme.bgSubtle : palette.mid)
                }
                contentItem: Label {
                    text: parent.text
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: parent.enabled
                        ? (page.theme ? page.theme.accentText : palette.highlightedText)
                        : (page.theme ? page.theme.textMuted : palette.windowText)
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                Accessible.name: qsTr("Export redacted diagnostic report preview")
            }
            Label {
                visible: !Boolean(page.viewModel.preview)
                text: qsTr("Run a diagnostic scan first to generate a redacted report preview.")
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        GridLayout {
            visible: page.hasPreview
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 3 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard {
                Layout.fillWidth: true
                theme: page.theme
                metricTitle: qsTr("Redacted Home Paths")
                metric: ({ state: "available", value: String(page.reportPreview.redacted_home_paths || 0), sampling: qsTr("Masked before export") })
            }
            MetricCard {
                Layout.fillWidth: true
                theme: page.theme
                metricTitle: qsTr("Redacted IPs / MACs")
                metric: ({ state: "available", value: String((page.reportPreview.redacted_ip_addresses || 0) + (page.reportPreview.redacted_mac_addresses || 0)), sampling: qsTr("Masked before export") })
            }
            MetricCard {
                Layout.fillWidth: true
                theme: page.theme
                metricTitle: qsTr("Excluded Evidence")
                metric: ({ state: "available", value: String(page.reportPreview.excluded_evidence_count || 0), sampling: qsTr("Secrets redacted: %1").arg(page.reportPreview.redacted_secrets || 0) })
            }
        }

        Frame {
            visible: page.hasPreview
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            Accessible.role: Accessible.Pane
            Accessible.name: qsTr("Generated redacted report preview")
            contentItem: ColumnLayout {
                spacing: 10

                Label {
                    text: qsTr("Scan %1 • Findings: %2 • Evidence: %3")
                        .arg(page.reportPreview.scan_id || "")
                        .arg((page.reportPreview.findings_json || []).length)
                        .arg((page.reportPreview.evidence_json || []).length)
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    font.bold: true
                    font.pixelSize: 13
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                }

                ScrollView {
                    Layout.fillWidth: true
                    Layout.minimumHeight: 240
                    Layout.preferredHeight: 320
                    clip: true

                    TextArea {
                        readOnly: true
                        selectByMouse: true
                        padding: 10
                        wrapMode: Text.WrapAnywhere
                        font.family: "monospace"
                        font.pixelSize: 12
                        color: page.theme ? page.theme.textPrimary : palette.text
                        background: Rectangle {
                            color: page.theme ? page.theme.bgSidebar : palette.base
                            border.color: page.theme ? page.theme.border : palette.mid
                            border.width: 1
                            radius: page.theme ? page.theme.radiusSm : 6
                        }
                        text: JSON.stringify(page.reportPreview, null, 2)
                        Accessible.role: Accessible.StaticText
                        Accessible.name: qsTr("Redacted report preview JSON")
                    }
                }
            }
        }
    }
}
