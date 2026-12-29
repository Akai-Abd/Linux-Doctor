import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: table
    property var theme: null
    property var evidence: []
    spacing: 0

    Accessible.role: Accessible.Table
    Accessible.name: qsTr("Supporting evidence table")
    Accessible.description: qsTr("Timestamped, redacted observations linked to the selected finding")

    Label {
        visible: !table.evidence || table.evidence.length === 0
        text: qsTr("No evidence records attached.")
        color: table.theme ? table.theme.textMuted : palette.windowText
    }

    Frame {
        visible: Boolean(table.evidence && table.evidence.length > 0)
        Layout.fillWidth: true
        padding: 0
        background: Rectangle {
            color: table.theme ? table.theme.bgCard : palette.base
            border.color: table.theme ? table.theme.border : palette.mid
            border.width: 1
            radius: table.theme ? table.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 0

            // Column header row
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: headerRow.implicitHeight + 16
                color: table.theme ? table.theme.bgSidebar : palette.alternateBase
                radius: table.theme ? table.theme.radiusMd : 8

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: table.theme ? table.theme.border : palette.mid
                }

                RowLayout {
                    id: headerRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 12
                    anchors.rightMargin: 12
                    spacing: 12
                    Label { text: qsTr("Evidence Key"); font.bold: true; font.pixelSize: 12; color: table.theme ? table.theme.textMuted : palette.windowText; Layout.preferredWidth: 210 }
                    Label { text: qsTr("Value"); font.bold: true; font.pixelSize: 12; color: table.theme ? table.theme.textMuted : palette.windowText; Layout.fillWidth: true }
                    Label { text: qsTr("Source"); font.bold: true; font.pixelSize: 12; color: table.theme ? table.theme.textMuted : palette.windowText; Layout.preferredWidth: 110 }
                    Label { text: qsTr("Redaction"); font.bold: true; font.pixelSize: 12; color: table.theme ? table.theme.textMuted : palette.windowText; Layout.preferredWidth: 96 }
                }
            }

            Repeater {
                model: table.evidence || []
                Rectangle {
                    required property var modelData
                    required property int index
                    Layout.fillWidth: true
                    implicitHeight: Math.max(36, rowLayout.implicitHeight + 16)
                    color: index % 2 === 1
                        ? (table.theme ? table.theme.bgSubtle : palette.alternateBase)
                        : "transparent"

                    Rectangle {
                        visible: index > 0
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        height: 1
                        color: table.theme ? table.theme.border : palette.mid
                    }

                    RowLayout {
                        id: rowLayout
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.leftMargin: 12
                        anchors.rightMargin: 12
                        spacing: 12
                        Label {
                            text: modelData.key || ""
                            font.family: "monospace"
                            font.pixelSize: 12
                            color: table.theme ? table.theme.textPrimary : palette.windowText
                            Layout.preferredWidth: 210
                            wrapMode: Text.WrapAnywhere
                        }
                        Label {
                            text: modelData.value_display || qsTr("Unavailable")
                            font.family: "monospace"
                            font.pixelSize: 12
                            color: table.theme ? table.theme.textPrimary : palette.windowText
                            Layout.fillWidth: true
                            wrapMode: Text.WrapAnywhere
                        }
                        Label {
                            text: modelData.source_label || ""
                            font.pixelSize: 12
                            color: table.theme ? table.theme.textMuted : palette.windowText
                            Layout.preferredWidth: 110
                            wrapMode: Text.WordWrap
                        }
                        Label {
                            text: modelData.redaction_label || ""
                            font.pixelSize: 12
                            color: table.theme ? table.theme.textMuted : palette.windowText
                            Layout.preferredWidth: 96
                            wrapMode: Text.WordWrap
                        }
                    }
                }
            }
        }
    }
}
