import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ToolBar {
    id: bar
    property var theme: null
    property string searchQuery: ""
    property int unreadCount: 0
    signal searchTextChanged(string query)
    signal notificationsClicked()
    signal settingsClicked()

    implicitHeight: 54
    background: Rectangle {
        color: bar.theme ? bar.theme.bgContent : palette.window
        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: bar.theme ? bar.theme.border : palette.mid
        }
    }

    onSearchQueryChanged: {
        if (searchInput.text !== bar.searchQuery) {
            searchInput.text = bar.searchQuery
        }
    }

    Accessible.role: Accessible.ToolBar
    Accessible.name: qsTr("Header toolbar")
    Accessible.description: qsTr("Application title, search field, notifications, and settings")

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        spacing: 12

        AppIcon {
            size: 28
            Layout.alignment: Qt.AlignVCenter
        }

        ColumnLayout {
            spacing: 0
            Layout.alignment: Qt.AlignVCenter
            Label {
                text: qsTr("Linux Doctor")
                font.bold: true
                font.pixelSize: 16
                color: bar.theme ? bar.theme.textPrimary : palette.windowText
                Accessible.role: Accessible.Heading
                Accessible.name: qsTr("Linux Doctor")
            }
            Label {
                text: qsTr("Evidence-led diagnostics")
                font.pixelSize: 11
                color: bar.theme ? bar.theme.textMuted : palette.windowText
                opacity: bar.theme ? 1.0 : 0.7
            }
        }

        Item { Layout.fillWidth: true }

        GlobalSearch {
            id: searchInput
            theme: bar.theme
            Layout.preferredWidth: 320
            text: bar.searchQuery
            onQueryChanged: function(q) { bar.searchTextChanged(q) }
        }

        NotificationButton {
            theme: bar.theme
            unreadCount: bar.unreadCount
            onClicked: bar.notificationsClicked()
        }

        SettingsButton {
            theme: bar.theme
            onClicked: bar.settingsClicked()
        }
    }
}
