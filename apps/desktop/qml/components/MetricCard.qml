import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Renders "Unavailable" with explicit reason when absent — never substitutes zero.
Frame {
    id: card
    property var theme: null
    property string metricTitle: ""
    property var metric: ({})
    readonly property bool isAvailable: metric && metric.state === "available"
    readonly property string primaryText: isAvailable ? (metric.value + (metric.unit ? " " + metric.unit : "")) : qsTr("Unavailable")
    readonly property string secondaryText: isAvailable ? (metric.sampling || "") : (metric && metric.reason ? metric.reason : qsTr("No observation available."))

    padding: 14

    background: Rectangle {
        color: card.theme ? card.theme.bgCard : palette.base
        border.color: card.theme ? card.theme.border : palette.mid
        border.width: 1
        radius: card.theme ? card.theme.radiusMd : 8
    }

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("%1: %2").arg(card.metricTitle).arg(card.primaryText)
    Accessible.description: card.secondaryText

    contentItem: ColumnLayout {
        spacing: 4
        Label {
            text: card.metricTitle
            font.bold: true
            font.pixelSize: 12
            color: card.theme ? card.theme.textMuted : palette.windowText
        }
        Label {
            text: card.primaryText
            font.pixelSize: 17
            font.weight: Font.Medium
            color: card.isAvailable
                ? (card.theme ? card.theme.textPrimary : palette.windowText)
                : (card.theme ? card.theme.textMuted : palette.windowText)
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
        Label {
            text: card.secondaryText
            font.pixelSize: 12
            color: card.theme ? card.theme.textMuted : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
    }
}
