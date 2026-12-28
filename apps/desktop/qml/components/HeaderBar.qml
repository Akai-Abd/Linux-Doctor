import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ToolBar {
    id: bar
    property string searchQuery: ""
    signal searchTextChanged(string query)
    signal notificationsClicked()
    signal settingsClicked()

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

        Label {
            text: qsTr("Linux Doctor")
            font.bold: true
            font.pixelSize: 18
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Linux Doctor")
        }

        Item { Layout.fillWidth: true }

        GlobalSearch {
            id: searchInput
            Layout.preferredWidth: 320
            text: bar.searchQuery
            onQueryChanged: function(q) { bar.searchTextChanged(q) }
        }

        NotificationButton {
            onClicked: bar.notificationsClicked()
        }

        SettingsButton {
            onClicked: bar.settingsClicked()
        }
    }
}
