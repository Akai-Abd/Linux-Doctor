import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Packages")
    Accessible.description: qsTr("Detected package managers and transaction preview requirements")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Packages")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Packages")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard {
                Layout.fillWidth: true
                theme: page.theme
                metricTitle: qsTr("Detected Managers")
                metric: (page.viewModel.detected_managers && page.viewModel.detected_managers.length > 0)
                    ? ({ state: "available", value: page.viewModel.detected_managers.join(", "), sampling: qsTr("Detected from host profile") })
                    : ({ state: "unavailable", reason: qsTr("No supported package managers detected.") })
            }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Broken Dependency Check"); metric: page.viewModel.broken_dependency_status || ({}) }
        }
        Frame {
            visible: Boolean(page.viewModel.preview_notice)
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: page.viewModel.preview_notice || ""
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
    }
}
