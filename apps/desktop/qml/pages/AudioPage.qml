import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Audio")
    Accessible.description: qsTr("Audio server status, ALSA card count, and manual verification guidance")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Audio")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Audio")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Audio Server"); metric: page.viewModel.audio_server_status || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("ALSA Sound Cards"); metric: page.viewModel.alsa_cards_count || ({}) }
        }
        Frame {
            visible: Boolean(page.viewModel.test_guidance)
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: page.viewModel.test_guidance || ""
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
    }
}
