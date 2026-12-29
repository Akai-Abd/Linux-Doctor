import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Settings")
    Accessible.description: qsTr("Privacy controls, retention windows, update channel, and runtime status")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Settings")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Settings")
        }

        Frame {
            Layout.fillWidth: true
            padding: 16
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            contentItem: ColumnLayout {
                spacing: 10

                Repeater {
                    model: [
                        { label: qsTr("Strict redaction"), value: page.viewModel.strict_redaction ? qsTr("Enabled") : qsTr("Disabled") },
                        { label: qsTr("Telemetry opt-in"), value: page.viewModel.telemetry_enabled ? qsTr("Enabled") : qsTr("Disabled") },
                        { label: qsTr("Remote knowledge"), value: page.viewModel.remote_knowledge_enabled ? qsTr("Enabled") : qsTr("Disabled") },
                        { label: qsTr("Remote AI"), value: page.viewModel.remote_ai_enabled ? qsTr("Enabled") : qsTr("Disabled") },
                        { label: qsTr("Raw evidence retention"), value: qsTr("%1 days").arg(page.viewModel.raw_evidence_retention_days || 30) },
                        { label: qsTr("Audit retention"), value: qsTr("%1 days (minimum 180)").arg(page.viewModel.audit_retention_days || 180) },
                        { label: qsTr("Update channel"), value: page.viewModel.update_channel || "stable" }
                    ]
                    ColumnLayout {
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        spacing: 10
                        Rectangle {
                            visible: index > 0
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: page.theme ? page.theme.border : palette.mid
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            Label {
                                text: modelData.label
                                font.pixelSize: 13
                                color: page.theme ? page.theme.textMuted : palette.windowText
                                Layout.fillWidth: true
                            }
                            Label {
                                text: modelData.value
                                font.pixelSize: 13
                                font.bold: true
                                color: page.theme ? page.theme.textPrimary : palette.windowText
                            }
                        }
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    Layout.topMargin: 4
                    color: page.theme ? page.theme.border : palette.mid
                }

                Label {
                    text: page.viewModel.ui_runtime_status || ""
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }
    }
}
