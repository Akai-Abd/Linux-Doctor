import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: options
    property var theme: null
    property var remediationIds: []
    property string availabilityNote: ""
    signal reviewRequested(string playbookId)
    spacing: 8

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair options")
    Accessible.description: qsTr("Compatible playbooks require plan review before execution")

    Frame {
        Layout.fillWidth: true
        padding: 12
        background: Rectangle {
            color: options.theme ? options.theme.bgSubtle : palette.alternateBase
            border.color: options.theme ? options.theme.border : palette.mid
            border.width: 1
            radius: options.theme ? options.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 8
            Label {
                text: options.availabilityNote
                font.pixelSize: 12
                color: options.theme ? options.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }

            Label {
                visible: !options.remediationIds || options.remediationIds.length === 0
                text: qsTr("No automated repair playbooks are available for this finding.")
                font.pixelSize: 12
                color: options.theme ? options.theme.textMuted : palette.windowText
            }

            Repeater {
                model: options.remediationIds || []
                RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: 12
                    Label {
                        text: String(modelData)
                        font.family: "monospace"
                        font.pixelSize: 12
                        color: options.theme ? options.theme.textPrimary : palette.windowText
                        Layout.fillWidth: true
                    }
                    Button {
                        id: reviewBtn
                        text: qsTr("Review repair plan")
                        activeFocusOnTab: true
                        leftPadding: 14
                        rightPadding: 14
                        onClicked: options.reviewRequested(String(modelData))
                        background: Rectangle {
                            radius: options.theme ? options.theme.radiusSm : 6
                            color: reviewBtn.hovered
                                ? (options.theme ? options.theme.accentHover : palette.highlight)
                                : (options.theme ? options.theme.accent : palette.highlight)
                            border.color: reviewBtn.visualFocus ? (options.theme ? options.theme.accentCyan : palette.highlight) : "transparent"
                            border.width: reviewBtn.visualFocus ? 2 : 0
                        }
                        contentItem: Label {
                            text: reviewBtn.text
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                            color: options.theme ? options.theme.accentText : palette.highlightedText
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                        Accessible.name: qsTr("Review repair plan %1").arg(String(modelData))
                    }
                }
            }
        }
    }
}
