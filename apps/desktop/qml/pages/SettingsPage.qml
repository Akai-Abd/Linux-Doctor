import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    signal saveSettingRequested(string key, string valueJson)

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Settings")
    Accessible.description: qsTr("Privacy controls, retention windows, update channel, privilege status, and runtime status")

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
            visible: Boolean(page.viewModel.running_as_root)
            Layout.fillWidth: true
            padding: 10
            background: Rectangle {
                color: page.theme ? page.theme.warningBg : palette.alternateBase
                border.color: page.theme ? page.theme.warningBorder : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            Accessible.role: Accessible.AlertMessage
            Accessible.name: qsTr("Root privilege warning")
            contentItem: Label {
                text: qsTr("[!] Running as root is not recommended; desktop shell should run unprivileged.")
                font.pixelSize: 12
                color: page.theme ? page.theme.warningText : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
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
                spacing: 12

                Repeater {
                    model: [
                        { key: "strict_redaction", label: qsTr("Strict redaction"), desc: qsTr("Mask home paths, IPs, MACs, and secrets in reports"), checked: Boolean(page.viewModel.strict_redaction) },
                        { key: "telemetry_enabled", label: qsTr("Telemetry opt-in"), desc: qsTr("Off by default; opt-in only"), checked: Boolean(page.viewModel.telemetry_enabled) },
                        { key: "remote_knowledge_enabled", label: qsTr("Remote knowledge"), desc: qsTr("Offline-first default; enables optional remote lookups"), checked: Boolean(page.viewModel.remote_knowledge_enabled) },
                        { key: "remote_ai_enabled", label: qsTr("Remote AI"), desc: qsTr("Disabled by default; requires explicit opt-in"), checked: Boolean(page.viewModel.remote_ai_enabled) }
                    ]
                    ColumnLayout {
                        id: toggleRow
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        spacing: 10
                        Rectangle {
                            visible: toggleRow.index > 0
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: page.theme ? page.theme.border : palette.mid
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 12
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 2
                                Label {
                                    text: toggleRow.modelData.label
                                    font.pixelSize: 13
                                    font.bold: true
                                    color: page.theme ? page.theme.textPrimary : palette.windowText
                                }
                                Label {
                                    text: toggleRow.modelData.desc
                                    font.pixelSize: 11
                                    color: page.theme ? page.theme.textMuted : palette.windowText
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }
                            }
                            Switch {
                                id: settingSwitch
                                checked: toggleRow.modelData.checked
                                activeFocusOnTab: true
                                onToggled: {
                                    var nextVal = settingSwitch.checked ? "true" : "false"
                                    settingSwitch.checked = Qt.binding(function() { return toggleRow.modelData.checked })
                                    page.saveSettingRequested(toggleRow.modelData.key, nextVal)
                                }
                                Accessible.name: toggleRow.modelData.label
                            }
                        }
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    color: page.theme ? page.theme.border : palette.mid
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12
                    Label {
                        text: qsTr("Raw evidence retention (days)")
                        font.pixelSize: 13
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        Layout.fillWidth: true
                    }
                    SpinBox {
                        id: rawRetentionSpin
                        from: 1
                        to: 3650
                        value: page.viewModel.raw_evidence_retention_days || 30
                        editable: true
                        activeFocusOnTab: true
                        Accessible.name: qsTr("Raw evidence retention days")
                    }
                    Button {
                        text: qsTr("Save")
                        activeFocusOnTab: true
                        enabled: rawRetentionSpin.value !== (page.viewModel.raw_evidence_retention_days || 30)
                        onClicked: page.saveSettingRequested("raw_evidence_retention_days", String(rawRetentionSpin.value))
                        Accessible.name: qsTr("Save raw evidence retention")
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    color: page.theme ? page.theme.border : palette.mid
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12
                    Label {
                        text: qsTr("Audit retention (days, minimum 180)")
                        font.pixelSize: 13
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        Layout.fillWidth: true
                    }
                    SpinBox {
                        id: auditRetentionSpin
                        from: 180
                        to: 3650
                        value: page.viewModel.audit_retention_days || 180
                        editable: true
                        activeFocusOnTab: true
                        Accessible.name: qsTr("Audit retention days")
                    }
                    Button {
                        text: qsTr("Save")
                        activeFocusOnTab: true
                        enabled: auditRetentionSpin.value !== (page.viewModel.audit_retention_days || 180)
                        onClicked: page.saveSettingRequested("audit_retention_days", String(auditRetentionSpin.value))
                        Accessible.name: qsTr("Save audit retention")
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    color: page.theme ? page.theme.border : palette.mid
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: qsTr("Update channel")
                        font.pixelSize: 13
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        Layout.fillWidth: true
                    }
                    Label {
                        text: page.viewModel.update_channel || "stable"
                        font.pixelSize: 13
                        font.bold: true
                        color: page.theme ? page.theme.textPrimary : palette.windowText
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: qsTr("Desktop process privilege")
                        font.pixelSize: 13
                        color: page.theme ? page.theme.textMuted : palette.windowText
                        Layout.fillWidth: true
                    }
                    Label {
                        text: page.viewModel.running_as_root ? qsTr("Root (not recommended)") : qsTr("Unprivileged user")
                        font.pixelSize: 13
                        font.bold: true
                        color: page.viewModel.running_as_root
                            ? (page.theme ? page.theme.warningText : palette.windowText)
                            : (page.theme ? page.theme.successText : palette.windowText)
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    Layout.topMargin: 2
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
