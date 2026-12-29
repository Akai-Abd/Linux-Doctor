import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: stepsRoot
    property var theme: null
    property var steps: []
    spacing: 8

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair steps")
    Accessible.description: qsTr("Ordered allowlisted operations, reversibility, and risk indicators")

    Repeater {
        model: stepsRoot.steps || []
        Frame {
            required property var modelData
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: stepsRoot.theme ? stepsRoot.theme.bgCard : palette.base
                border.color: stepsRoot.theme ? stepsRoot.theme.border : palette.mid
                border.width: 1
                radius: stepsRoot.theme ? stepsRoot.theme.radiusMd : 8
            }
            contentItem: RowLayout {
                spacing: 12
                RiskBadge {
                    theme: stepsRoot.theme
                    labelText: modelData.risk ? modelData.risk.label : qsTr("Unavailable")
                    iconToken: modelData.risk ? modelData.risk.icon : "info-circle"
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    Label { text: modelData.title || ""; font.bold: true; font.pixelSize: 13; color: stepsRoot.theme ? stepsRoot.theme.textPrimary : palette.windowText }
                    Label {
                        text: qsTr("Operation: %1 • Reversible: %2").arg(modelData.operation_id || "").arg(modelData.reversible ? qsTr("Yes") : qsTr("No"))
                        font.pixelSize: 12
                        font.family: "monospace"
                        color: stepsRoot.theme ? stepsRoot.theme.textMuted : palette.windowText
                    }
                }
                Label {
                    text: modelData.state_label || ""
                    font.pixelSize: 12
                    color: stepsRoot.theme ? stepsRoot.theme.textMuted : palette.windowText
                }
            }
        }
    }
}
