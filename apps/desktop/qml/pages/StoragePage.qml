import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Storage")
    Accessible.description: qsTr("Read-only filesystem mount inventory, capacity status, and SMART availability")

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
