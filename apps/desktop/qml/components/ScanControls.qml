import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

RowLayout {
    id: controls
    property bool canCancel: false
    property bool isScanning: false
    signal startRequested()
    signal cancelRequested()
    spacing: 12

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Scan controls")
    Accessible.description: qsTr("Start or cancel a read-only diagnostic scan")

    Button {
        text: qsTr("Run diagnostic scan")
        enabled: !controls.isScanning
        activeFocusOnTab: true
        onClicked: controls.startRequested()
        Accessible.name: qsTr("Run diagnostic scan")
    }

    Button {
        text: qsTr("Cancel scan")
        enabled: controls.canCancel
        activeFocusOnTab: true
        onClicked: controls.cancelRequested()
        Accessible.name: qsTr("Cancel active diagnostic scan")
    }
}
