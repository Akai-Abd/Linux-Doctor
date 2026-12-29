import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Rectangle {
    id: rail
    property var theme: null
    property string currentPage: "overview"
    property var items: []
    signal pageSelected(string pageId)

    color: rail.theme ? rail.theme.bgSidebar : palette.alternateBase

    Rectangle {
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.right: parent.right
        width: 1
        color: rail.theme ? rail.theme.border : palette.mid
    }

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Primary navigation")
    Accessible.description: qsTr("Select one of the 16 diagnostic, repair, report, or settings screens")

    ScrollView {
        anchors.fill: parent
        anchors.rightMargin: 1
        clip: true

        ColumnLayout {
            width: rail.width - 1
            spacing: 2

            Item { Layout.preferredHeight: 6 }

            Repeater {
                model: rail.items

                ItemDelegate {
                    id: navItem
                    required property var modelData
                    readonly property bool isActive: rail.currentPage === modelData.screen

                    Layout.fillWidth: true
                    Layout.leftMargin: 8
                    Layout.rightMargin: 8
                    implicitHeight: 34
                    leftPadding: 12
                    rightPadding: 12
                    text: String(modelData.title || "").replace(/&/g, "&&")
                    highlighted: navItem.isActive
                    activeFocusOnTab: true
                    onClicked: rail.pageSelected(navItem.modelData.screen)
                    Keys.onReturnPressed: rail.pageSelected(navItem.modelData.screen)
                    Keys.onSpacePressed: rail.pageSelected(navItem.modelData.screen)

                    background: Rectangle {
                        radius: rail.theme ? rail.theme.radiusSm : 6
                        color: navItem.isActive
                            ? (rail.theme ? rail.theme.accent : palette.highlight)
                            : (navItem.hovered ? (rail.theme ? rail.theme.bgHover : palette.midlight) : "transparent")
                        border.color: navItem.visualFocus ? (rail.theme ? rail.theme.accentCyan : palette.highlight) : "transparent"
                        border.width: navItem.visualFocus ? 2 : 0
                    }

                    contentItem: Label {
                        text: navItem.modelData.title || ""
                        font.pixelSize: 13
                        font.weight: navItem.isActive ? Font.DemiBold : Font.Normal
                        color: navItem.isActive
                            ? (rail.theme ? rail.theme.accentText : palette.highlightedText)
                            : (rail.theme ? rail.theme.textPrimary : palette.windowText)
                        elide: Text.ElideRight
                        verticalAlignment: Text.AlignVCenter
                    }

                    Accessible.role: Accessible.ListItem
                    Accessible.name: navItem.modelData.title || ""
                    Accessible.description: qsTr("Navigate to %1").arg(navItem.modelData.title || "")
                }
            }

            Item { Layout.preferredHeight: 8 }
        }
    }
}
