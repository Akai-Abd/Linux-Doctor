import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Boot and Kernel")
    Accessible.description: qsTr("Kernel release, firmware mode, Secure Boot, DKMS, boot entries, installed kernels, system file checks, downgrade safety guidance, and offline recovery guides")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label {
            text: qsTr("Boot & Kernel")
            font.pixelSize: 24
            font.bold: true
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Boot and Kernel")
        }

        Label {
            text: page.viewModel.safety_notice || ""
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
            Accessible.role: Accessible.StaticText
            Accessible.name: page.viewModel.safety_notice || qsTr("Bootloader safety notice")
        }

        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Kernel Release"); metric: page.viewModel.kernel_release || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Architecture"); metric: page.viewModel.architecture || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Init System"); metric: page.viewModel.init_system || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Firmware Mode"); metric: page.viewModel.firmware_mode || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Secure Boot"); metric: page.viewModel.secure_boot || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("DKMS Status"); metric: page.viewModel.dkms_status || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Boot Entries"); metric: page.viewModel.boot_entries || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Kernel Modules"); metric: page.viewModel.module_status || ({}) }

        Frame {
            Layout.fillWidth: true
            Accessible.role: Accessible.Pane
            Accessible.name: qsTr("Kernel Downgrade Safety")
            Accessible.description: page.viewModel.downgrade_safety_note || qsTr("Kernel downgrade safety guidance")

            contentItem: ColumnLayout {
                spacing: 6
                Label {
                    text: qsTr("Kernel Downgrade Safety")
                    font.pixelSize: 16
                    font.bold: true
                    Accessible.role: Accessible.Heading
                    Accessible.name: qsTr("Kernel Downgrade Safety")
                }
                Label {
                    text: page.viewModel.downgrade_safety_note || qsTr("Unavailable")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    Accessible.role: Accessible.StaticText
                    Accessible.name: page.viewModel.downgrade_safety_note || qsTr("Unavailable")
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            Accessible.role: Accessible.List
            Accessible.name: qsTr("Installed Kernels")
            Accessible.description: qsTr("Kernel images found in /boot and their initramfs status")

            contentItem: ColumnLayout {
                spacing: 6
                Label {
                    text: qsTr("Installed Kernels")
                    font.pixelSize: 16
                    font.bold: true
                    Accessible.role: Accessible.Heading
                    Accessible.name: qsTr("Installed Kernels")
                }
                Label {
                    visible: !(page.viewModel.installed_kernels && page.viewModel.installed_kernels.length > 0)
                    text: qsTr("No installed kernel inventory was collected.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.viewModel.installed_kernels || []
                    delegate: Label {
                        required property var modelData
                        readonly property string runningLabel: modelData.is_running ? qsTr("Running") : qsTr("Installed")
                        readonly property string initramfsLabel: modelData.has_initramfs ? qsTr("Initramfs present") : qsTr("Initramfs missing")
                        text: modelData.version + " — " + runningLabel + " (" + initramfsLabel + ")"
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                        Accessible.role: Accessible.ListItem
                        Accessible.name: text
                    }
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            Accessible.role: Accessible.List
            Accessible.name: qsTr("Driver Mismatches")
            Accessible.description: qsTr("DKMS or out-of-tree driver mismatches affecting the running kernel")

            contentItem: ColumnLayout {
                spacing: 6
                Label {
                    text: qsTr("Driver Mismatches")
                    font.pixelSize: 16
                    font.bold: true
                    Accessible.role: Accessible.Heading
                    Accessible.name: qsTr("Driver Mismatches")
                }
                Label {
                    visible: !(page.viewModel.driver_mismatches && page.viewModel.driver_mismatches.length > 0)
                    text: qsTr("No driver mismatches reported in the latest scan. Check DKMS status above for tool availability.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.viewModel.driver_mismatches || []
                    delegate: Label {
                        required property var modelData
                        text: String(modelData)
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                        Accessible.role: Accessible.ListItem
                        Accessible.name: text
                    }
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            Accessible.role: Accessible.List
            Accessible.name: qsTr("System File Checks")
            Accessible.description: qsTr("Read-only integrity checks for critical /etc configuration files")

            contentItem: ColumnLayout {
                spacing: 6
                Label {
                    text: qsTr("System File Checks")
                    font.pixelSize: 16
                    font.bold: true
                    Accessible.role: Accessible.Heading
                    Accessible.name: qsTr("System File Checks")
                }
                Label {
                    visible: !(page.viewModel.system_file_checks && page.viewModel.system_file_checks.length > 0)
                    text: qsTr("No system file checks were collected in the latest scan.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.viewModel.system_file_checks || []
                    delegate: ColumnLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 2
                        Label {
                            readonly property string backupLabel: modelData.backup_required ? qsTr("Backup required") : qsTr("No backup required")
                            readonly property string issueLabel: modelData.issue_count === 1 ? qsTr("1 issue") : modelData.issue_count + qsTr(" issues")
                            text: modelData.path + " — " + modelData.status + " (" + issueLabel + ", " + backupLabel + ")"
                            font.bold: true
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                            Accessible.role: Accessible.ListItem
                            Accessible.name: text
                        }
                        Label {
                            text: modelData.summary || ""
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                            opacity: 0.85
                        }
                    }
                }
            }
        }

        Frame {
            Layout.fillWidth: true
            Accessible.role: Accessible.List
            Accessible.name: qsTr("Offline Recovery Guides")
            Accessible.description: qsTr("Built-in emergency mode, boot, filesystem, and package recovery guides available offline")

            contentItem: ColumnLayout {
                spacing: 10
                Label {
                    text: qsTr("Offline Recovery Guides")
                    font.pixelSize: 16
                    font.bold: true
                    Accessible.role: Accessible.Heading
                    Accessible.name: qsTr("Offline Recovery Guides")
                }
                Repeater {
                    model: page.viewModel.recovery_guides || []
                    delegate: Frame {
                        id: guideCard
                        required property var modelData
                        Layout.fillWidth: true
                        Accessible.role: Accessible.Pane
                        Accessible.name: guideCard.modelData.title || qsTr("Recovery Guide")
                        Accessible.description: guideCard.modelData.applies_when || ""

                        contentItem: ColumnLayout {
                            spacing: 4
                            Label {
                                readonly property string mediaTag: guideCard.modelData.requires_live_media ? qsTr(" [Live media recommended]") : ""
                                text: (guideCard.modelData.title || "") + mediaTag
                                font.bold: true
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                            Label {
                                text: guideCard.modelData.applies_when || ""
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                            Label {
                                text: qsTr("Warning: ") + (guideCard.modelData.risk_notice || "")
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                            Repeater {
                                model: guideCard.modelData.steps || []
                                delegate: Label {
                                    required property var modelData
                                    required property int index
                                    text: (index + 1) + ". " + modelData
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }
                            }
                            Label {
                                visible: guideCard.modelData.do_not_do && guideCard.modelData.do_not_do.length > 0
                                text: qsTr("Avoid:")
                                font.bold: true
                                Layout.fillWidth: true
                            }
                            Repeater {
                                model: guideCard.modelData.do_not_do || []
                                delegate: Label {
                                    required property var modelData
                                    text: "• " + modelData
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }
                            }
                            Label {
                                text: guideCard.modelData.distro_notes || ""
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                                opacity: 0.85
                            }
                        }
                    }
                }
            }
        }
    }
}
