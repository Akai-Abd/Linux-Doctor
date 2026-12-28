import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Hardware")
    Accessible.description: qsTr("Detected hardware inventory and read-only source freshness")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Hardware"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Hardware") }
        Label { text: page.viewModel.freshness_note || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }

        Label {
            visible: !page.viewModel.devices || page.viewModel.devices.length === 0
            text: qsTr("No hardware entries available yet.")
        }

        Repeater {
            model: page.viewModel.devices || []
            Frame {
                Layout.fillWidth: true
                contentItem: ColumnLayout {
                    Label { text: modelData.class_label || qsTr("Device"); font.bold: true }
                    MetricCard { metricTitle: qsTr("Vendor"); metric: modelData.vendor || ({}) }
                    MetricCard { metricTitle: qsTr("Model"); metric: modelData.model || ({}) }
                    MetricCard { metricTitle: qsTr("Driver"); metric: modelData.driver || ({}) }
                }
            }
        }
    }
}
