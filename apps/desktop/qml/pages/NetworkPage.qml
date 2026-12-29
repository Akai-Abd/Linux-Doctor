import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Network")
    Accessible.description: qsTr("Network interface inventory, route table status, DNS status, and redaction notice")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Network")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Network")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Interface Count"); metric: page.viewModel.interface_count || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Route Table"); metric: page.viewModel.route_table || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("DNS Status"); metric: page.viewModel.dns_status || ({}) }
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
                    text: qsTr("Interfaces: %1").arg((page.viewModel.interfaces && page.viewModel.interfaces.length > 0) ? page.viewModel.interfaces.join(", ") : qsTr("Unavailable"))
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.viewModel.redaction_notice)
                    text: page.viewModel.redaction_notice || ""
                    font.pixelSize: 12
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }
    }
}
