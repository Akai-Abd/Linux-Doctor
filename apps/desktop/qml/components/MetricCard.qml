import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Renders "Unavailable" with explicit reason when absent — never substitutes zero.
Frame {
    id: card
    property string metricTitle: ""
    property var metric: ({})
    readonly property bool isAvailable: metric && metric.state === "available"
    readonly property string primaryText: isAvailable ? (metric.value + (metric.unit ? " " + metric.unit : "")) : qsTr("Unavailable")
    readonly property string secondaryText: isAvailable ? (metric.sampling || "") : (metric && metric.reason ? metric.reason : qsTr("No observation available."))

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("%1: %2").arg(card.metricTitle).arg(card.primaryText)
    Accessible.description: card.secondaryText

    ColumnLayout {
        spacing: 4
        anchors.fill: parent
        Label {
            text: card.metricTitle
            font.bold: true
        }
        Label {
            text: card.primaryText
            font.pixelSize: 18
        }
        Label {
            text: card.secondaryText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
            opacity: 0.8
        }
    }
}
