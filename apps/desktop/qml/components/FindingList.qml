import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: listRoot
    property var theme: null
    property var findings: []
    signal findingClicked(string findingId)

    spacing: 8
    Accessible.role: Accessible.List
    Accessible.name: qsTr("Diagnostic findings")
    Accessible.description: qsTr("Findings with severity icon, confidence, honesty status, and summary")

    Label {
        visible: !listRoot.findings || listRoot.findings.length === 0
        text: qsTr("No findings recorded yet. Run a diagnostic scan to collect evidence.")
        color: listRoot.theme ? listRoot.theme.textMuted : palette.windowText
    }

    Repeater {
        model: listRoot.findings || []

        Frame {
            required property var modelData
            Layout.fillWidth: true
            padding: 12
            activeFocusOnTab: true
            Keys.onReturnPressed: listRoot.findingClicked(modelData.id)
            Keys.onSpacePressed: listRoot.findingClicked(modelData.id)

            background: Rectangle {
                color: listRoot.theme ? listRoot.theme.bgCard : palette.base
                border.color: listRoot.theme ? listRoot.theme.border : palette.mid
                border.width: 1
                radius: listRoot.theme ? listRoot.theme.radiusMd : 8
            }

            contentItem: RowLayout {
                spacing: 12

                RiskBadge {
                    theme: listRoot.theme
                    labelText: modelData.severity_label || qsTr("Info")
                    iconToken: modelData.severity_icon || "info-circle"
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    Label {
                        text: modelData.title || ""
                        font.bold: true
                        font.pixelSize: 13
                        color: listRoot.theme ? listRoot.theme.textPrimary : palette.windowText
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                    Label {
                        text: qsTr("%1 • Confidence: %2 • %3").arg(modelData.status_label || qsTr("Unknown")).arg(modelData.confidence_label || qsTr("Low")).arg(modelData.summary || "")
                        font.pixelSize: 12
                        color: listRoot.theme ? listRoot.theme.textMuted : palette.windowText
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                }

                Button {
                    text: qsTr("Inspect")
                    activeFocusOnTab: true
                    onClicked: listRoot.findingClicked(modelData.id)
                    Accessible.name: qsTr("Inspect finding %1").arg(modelData.title || "")
                }
            }
        }
    }
}
