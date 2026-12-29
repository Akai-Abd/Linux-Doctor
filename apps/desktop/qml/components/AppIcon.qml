import QtQuick

// Crisp vector rendering of packaging/icons/org.linuxdoctor.Desktop.svg using QtQuick Canvas
// so no extra Qt SVG runtime package dependency is required on Ubuntu 24.04.
Canvas {
    id: icon
    property int size: 28
    readonly property real dpr: Screen.devicePixelRatio || 1.0
    implicitWidth: size
    implicitHeight: size
    width: size
    height: size
    canvasSize: Qt.size(Math.max(1, Math.round(width * dpr)), Math.max(1, Math.round(height * dpr)))
    antialiasing: true
    renderTarget: Canvas.Image

    Accessible.role: Accessible.Graphic
    Accessible.name: qsTr("Linux Doctor icon")

    onSizeChanged: requestPaint()
    onWidthChanged: requestPaint()
    onHeightChanged: requestPaint()
    onDprChanged: requestPaint()

    onPaint: {
        var ctx = getContext("2d")
        ctx.reset()
        var scale = Math.min(width, height) / 128.0
        ctx.save()
        ctx.scale(scale * dpr, scale * dpr)

        // Outer rounded badge (#0f172a with emerald -> cyan border)
        var x = 6, y = 6, w = 116, h = 116, r = 26
        ctx.beginPath()
        ctx.moveTo(x + r, y)
        ctx.lineTo(x + w - r, y)
        ctx.quadraticCurveTo(x + w, y, x + w, y + r)
        ctx.lineTo(x + w, y + h - r)
        ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h)
        ctx.lineTo(x + r, y + h)
        ctx.quadraticCurveTo(x, y + h, x, y + h - r)
        ctx.lineTo(x, y + r)
        ctx.quadraticCurveTo(x, y, x + r, y)
        ctx.closePath()
        ctx.fillStyle = "#0f172a"
        ctx.fill()

        var borderGrad = ctx.createLinearGradient(6, 6, 122, 122)
        borderGrad.addColorStop(0.0, "rgba(52, 211, 153, 0.55)")
        borderGrad.addColorStop(1.0, "rgba(34, 211, 238, 0.25)")
        ctx.strokeStyle = borderGrad
        ctx.lineWidth = 2.5
        ctx.stroke()

        // Inner shield (#0b1220 with emerald -> cyan -> blue stroke)
        ctx.beginPath()
        ctx.moveTo(64, 22)
        ctx.lineTo(94, 35)
        ctx.lineTo(94, 65)
        ctx.bezierCurveTo(94, 84, 81, 99, 64, 106)
        ctx.bezierCurveTo(47, 99, 34, 84, 34, 65)
        ctx.lineTo(34, 35)
        ctx.closePath()
        ctx.fillStyle = "#0b1220"
        ctx.fill()

        var accentGrad = ctx.createLinearGradient(34, 64, 94, 64)
        accentGrad.addColorStop(0.0, "#34d399")
        accentGrad.addColorStop(0.55, "#22d3ee")
        accentGrad.addColorStop(1.0, "#60a5fa")
        ctx.strokeStyle = accentGrad
        ctx.lineWidth = 3.2
        ctx.lineJoin = "round"
        ctx.stroke()

        // ECG pulse waveform (#34d399)
        ctx.beginPath()
        ctx.moveTo(43, 66)
        ctx.lineTo(53, 66)
        ctx.lineTo(58, 52)
        ctx.lineTo(65, 79)
        ctx.lineTo(72, 59)
        ctx.lineTo(76, 66)
        ctx.lineTo(85, 66)
        ctx.strokeStyle = "#34d399"
        ctx.lineWidth = 3.8
        ctx.lineCap = "round"
        ctx.lineJoin = "round"
        ctx.stroke()

        // Top accent dot (#22d3ee)
        ctx.beginPath()
        ctx.arc(64, 38, 3.4, 0, Math.PI * 2)
        ctx.fillStyle = "#22d3ee"
        ctx.fill()

        ctx.restore()
    }
}
