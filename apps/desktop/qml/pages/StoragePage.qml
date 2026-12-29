import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    function formatDiskSize(bytes) {
        var raw = Number(bytes)
        if (!isFinite(raw) || raw <= 0) {
            return qsTr("Size unavailable")
        }
        var units = ["B", "KiB", "MiB", "GiB", "TiB"]
        var value = raw
        var idx = 0
        while (value >= 1024 && idx < units.length - 1) {
            value /= 1024
            idx += 1
        }
        return (idx === 0 ? String(Math.round(value)) : value.toFixed(1)) + " " + units[idx]
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Storage")
    Accessible.description: qsTr("Read-only filesystem mount inventory, block devices, partitions, layouts, capacity status, and SMART availability")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Storage")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Storage")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Mount Count"); metric: page.viewModel.mount_count || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Capacity Status"); metric: page.viewModel.capacity_status || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("SMART Status"); metric: page.viewModel.smart_status || ({}) }
        }
        Frame {
            visible: Boolean(page.viewModel.block_devices && page.viewModel.block_devices.length > 0)
            Layout.fillWidth: true
            padding: 14
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            Accessible.role: Accessible.List
            Accessible.name: qsTr("Block devices")
            contentItem: ColumnLayout {
                spacing: 8
                Label {
                    text: qsTr("BLOCK DEVICES")
                    font.pixelSize: 11
                    font.bold: true
                    font.letterSpacing: 0.6
                    color: page.theme ? page.theme.textMuted : palette.windowText
                }
                Repeater {
                    model: page.viewModel.block_devices || []
                    RowLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 10
                        Label {
                            text: "/dev/" + (modelData.name || "?")
                            font.family: "monospace"
                            font.bold: true
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            Layout.preferredWidth: 110
                        }
                        Label {
                            text: modelData.model || qsTr("Model unavailable")
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Label {
                            text: qsTr("%1 • %2%3")
                                .arg(page.formatDiskSize(modelData.size_bytes))
                                .arg(modelData.rotational ? qsTr("HDD") : qsTr("SSD/NVMe"))
                                .arg(modelData.removable ? qsTr(" • Removable") : "")
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textMuted : palette.windowText
                        }
                    }
                }
            }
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
                    text: qsTr("Read-only mounts: %1").arg((page.viewModel.readonly_mounts && page.viewModel.readonly_mounts.length > 0) ? page.viewModel.readonly_mounts.join(", ") : qsTr("None detected"))
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.viewModel.partitions && page.viewModel.partitions.length > 0)
                    text: qsTr("Partitions: %1").arg((page.viewModel.partitions || []).join(", "))
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.viewModel.complex_layouts_summary)
                    text: qsTr("Layouts: %1").arg(page.viewModel.complex_layouts_summary || "")
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.viewModel.io_error_summary)
                    text: page.viewModel.io_error_summary || ""
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.viewModel.safety_notice)
                    text: page.viewModel.safety_notice || ""
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }
    }
}
