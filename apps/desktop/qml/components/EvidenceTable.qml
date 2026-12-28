import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: table
    property var evidence: []
    spacing: 6

    Accessible.role: Accessible.Table
    Accessible.name: qsTr("Supporting evidence table")
    Accessible.description: qsTr("Timestamped, redacted observations linked to the selected finding")

    Label {
        visible: !table.evidence || table.evidence.length === 0
        text: qsTr("No evidence records attached.")
    }

    Repeater {
        model: table.evidence || []
        Frame {
            Layout.fillWidth: true
            RowLayout {
                anchors.fill: parent
                spacing: 12
                Label { text: modelData.key || ""; font.bold: true; Layout.preferredWidth: 220; wrapMode: Text.WordWrap }
                Label { text: modelData.value_display || qsTr("Unavailable"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
                Label { text: modelData.source_label || "" }
                Label { text: modelData.redaction_label || "" }
            }
        }
    }
}
