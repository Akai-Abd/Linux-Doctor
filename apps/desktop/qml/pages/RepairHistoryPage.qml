import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair history")
    Accessible.description: qsTr("Immutable read-only history of persisted repair transactions and verification states")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Repair history")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Repair history")
        }
        Frame {
            visible: Boolean(page.viewModel.notice)
            Layout.fillWidth: true
            padding: 10
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: page.viewModel.notice || ""
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        Label {
            visible: !page.viewModel.transactions || page.viewModel.transactions.length === 0
            text: qsTr("No repair transactions recorded.")
            color: page.theme ? page.theme.textMuted : palette.windowText
        }

        Repeater {
            model: page.viewModel.transactions || []
            Frame {
                required property var modelData
                Layout.fillWidth: true
                padding: 14
                background: Rectangle {
                    color: page.theme ? page.theme.bgCard : palette.base
                    border.color: page.theme ? page.theme.border : palette.mid
                    border.width: 1
                    radius: page.theme ? page.theme.radiusMd : 8
                }
                contentItem: ColumnLayout {
                    spacing: 4
                    RiskBadge {
                        theme: page.theme
                        labelText: (modelData.risk && modelData.risk.label) ? modelData.risk.label : qsTr("Unavailable")
                        iconToken: (modelData.risk && modelData.risk.icon) ? modelData.risk.icon : "info-circle"
                    }
                    Label {
                        text: qsTr("%1 • %2").arg(modelData.playbook_id || qsTr("Unavailable")).arg(modelData.outcome_label || qsTr("Unknown"))
                        font.bold: true
                        font.pixelSize: 13
                        color: page.theme ? page.theme.textPrimary : palette.windowText
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                    Label {
                        visible: Boolean(modelData.created_at)
                        text: qsTr("Created: %1 • State: %2")
                            .arg(modelData.created_at ? Qt.formatDateTime(new Date(modelData.created_at), "yyyy-MM-dd HH:mm:ss") : "")
                            .arg(modelData.state || qsTr("unknown"))
                        font.pixelSize: 12
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                    Label {
                        text: modelData.rollback_status || ""
                        font.pixelSize: 12
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                    Label {
                        text: qsTr("Correlation ID: %1").arg(modelData.audit_correlation_id || "")
                        font.pixelSize: 12
                        font.family: "monospace"
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    RepairStepList {
                        visible: Array.isArray(modelData.steps) && modelData.steps.length > 0
                        Layout.fillWidth: true
                        Layout.topMargin: 6
                        theme: page.theme
                        steps: modelData.steps || []
                    }
                }
            }
        }
    }
}
