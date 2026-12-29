import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Hardware")
    Accessible.description: qsTr("Detected hardware inventory and read-only source freshness")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Hardware")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Hardware")
        }

        Frame {
            visible: Boolean(page.viewModel.freshness_note)
            Layout.fillWidth: true
            padding: 10
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: page.viewModel.freshness_note || ""
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        Label {
            visible: !page.viewModel.devices || page.viewModel.devices.length === 0
            text: qsTr("No hardware entries available yet.")
            color: page.theme ? page.theme.textMuted : palette.windowText
        }

        Repeater {
            model: page.viewModel.devices || []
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
                    spacing: 10
                    RowLayout {
                        Layout.fillWidth: true
                        Label {
                            text: modelData.class_label || qsTr("Device")
                            font.bold: true
                            font.pixelSize: 14
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            Layout.fillWidth: true
                        }
                        Label {
                            visible: Boolean(modelData.source_freshness)
                            text: modelData.source_freshness || ""
                            font.pixelSize: 11
                            color: page.theme ? page.theme.textMuted : palette.windowText
                        }
                    }
                    GridLayout {
                        Layout.fillWidth: true
                        columns: page.availableWidth >= 680 ? 3 : 1
                        columnSpacing: 10
                        rowSpacing: 10
                        MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Vendor"); metric: modelData.vendor || ({}) }
                        MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Model"); metric: modelData.model || ({}) }
                        MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Driver"); metric: modelData.driver || ({}) }
                    }
                }
            }
        }
    }
}
