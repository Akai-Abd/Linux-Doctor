import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Rectangle {
    id: rail
    property string currentPage: "overview"
    property var items: []
    signal pageSelected(string pageId)

    color: palette.alternateBase
    border.color: palette.mid
    border.width: 1

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Primary navigation")
    Accessible.description: qsTr("Select one of the 16 diagnostic, repair, report, or settings screens")

    ScrollView {
        anchors.fill: parent
        clip: true

        ColumnLayout {
            width: rail.width
            spacing: 2

            Repeater {
                model: rail.items

                ItemDelegate {
                    Layout.fillWidth: true
                    text: String(modelData.title || "").replace(/&/g, "&&")
                    highlighted: rail.currentPage === modelData.screen
                    activeFocusOnTab: true
                    onClicked: rail.pageSelected(modelData.screen)
                    Keys.onReturnPressed: rail.pageSelected(modelData.screen)
                    Keys.onSpacePressed: rail.pageSelected(modelData.screen)

                    Accessible.role: Accessible.ListItem
                    Accessible.name: modelData.title || ""
                    Accessible.description: qsTr("Navigate to %1").arg(modelData.title || "")
                }
            }
        }
    }
}
