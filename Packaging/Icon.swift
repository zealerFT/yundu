import AppKit
import Foundation

let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)

func color(_ rgb: UInt32) -> NSColor {
    NSColor(srgbRed: CGFloat((rgb >> 16) & 255) / 255,
            green: CGFloat((rgb >> 8) & 255) / 255,
            blue: CGFloat(rgb & 255) / 255, alpha: 1)
}

func drawRocket(compact: Bool) {
    let orientation = NSAffineTransform()
    orientation.translateX(by: 64, yBy: 64)
    orientation.rotate(byDegrees: -39)
    orientation.scale(by: compact ? 1.18 : 1.12)
    orientation.concat()

    let flame = NSBezierPath()
    flame.move(to: CGPoint(x: -6.6, y: -23))
    flame.curve(to: CGPoint(x: -0.8, y: -44),
                controlPoint1: CGPoint(x: -8.0, y: -30), controlPoint2: CGPoint(x: -3.3, y: -37))
    flame.curve(to: CGPoint(x: 6.6, y: -23),
                controlPoint1: CGPoint(x: 3.9, y: -37), controlPoint2: CGPoint(x: 8.0, y: -29))
    flame.close()
    color(0xFFD16B).setFill()
    flame.fill()

    let fins = NSBezierPath()
    fins.move(to: CGPoint(x: -11, y: 5))
    fins.curve(to: CGPoint(x: -23, y: -25),
               controlPoint1: CGPoint(x: -22, y: -3), controlPoint2: CGPoint(x: -24, y: -14))
    fins.curve(to: CGPoint(x: -20.5, y: -26), controlPoint1: CGPoint(x: -23, y: -27), controlPoint2: CGPoint(x: -22, y: -27.4))
    fins.line(to: CGPoint(x: -7, y: -17))
    fins.line(to: CGPoint(x: 7, y: -17))
    fins.line(to: CGPoint(x: 20.5, y: -26))
    fins.curve(to: CGPoint(x: 23, y: -25), controlPoint1: CGPoint(x: 22, y: -27.4), controlPoint2: CGPoint(x: 23, y: -27))
    fins.curve(to: CGPoint(x: 11, y: 5),
               controlPoint1: CGPoint(x: 24, y: -14), controlPoint2: CGPoint(x: 22, y: -3))
    fins.close()
    NSGradient(starting: color(0xFFF2D2), ending: color(0xF6C494))!.draw(in: fins, angle: 0)

    let nozzle = NSBezierPath(roundedRect: CGRect(x: -8.5, y: -22.5, width: 17, height: 7), xRadius: 2.2, yRadius: 2.2)
    color(0x693541).setFill()
    nozzle.fill()

    let hull = NSBezierPath()
    hull.move(to: CGPoint(x: -1.4, y: 43.4))
    hull.curve(to: CGPoint(x: 1.4, y: 43.4), controlPoint1: CGPoint(x: -0.5, y: 44.6), controlPoint2: CGPoint(x: 0.5, y: 44.6))
    hull.curve(to: CGPoint(x: 14, y: 4),
               controlPoint1: CGPoint(x: 9.6, y: 34), controlPoint2: CGPoint(x: 15.5, y: 18))
    hull.curve(to: CGPoint(x: 8.4, y: -16.5),
               controlPoint1: CGPoint(x: 13.8, y: -3.5), controlPoint2: CGPoint(x: 10.8, y: -12))
    hull.curve(to: CGPoint(x: 5.8, y: -18), controlPoint1: CGPoint(x: 7.8, y: -17.5), controlPoint2: CGPoint(x: 7, y: -18))
    hull.line(to: CGPoint(x: -5.8, y: -18))
    hull.curve(to: CGPoint(x: -8.4, y: -16.5), controlPoint1: CGPoint(x: -7, y: -18), controlPoint2: CGPoint(x: -7.8, y: -17.5))
    hull.curve(to: CGPoint(x: -14, y: 4),
               controlPoint1: CGPoint(x: -10.8, y: -12), controlPoint2: CGPoint(x: -13.8, y: -3.5))
    hull.curve(to: CGPoint(x: -1.4, y: 43.4),
               controlPoint1: CGPoint(x: -15.5, y: 18), controlPoint2: CGPoint(x: -9.6, y: 34))
    hull.close()
    NSGradient(starting: color(0xFFFCED), ending: color(0xFFE8C7))!.draw(in: hull, angle: 0)

    let radius: CGFloat = compact ? 7.7 : 6.9
    let window = CGRect(x: -radius, y: 13 - radius, width: 2 * radius, height: 2 * radius)
    color(0x572A3B).setFill()
    NSBezierPath(ovalIn: window).fill()
    if !compact {
        color(0xCC936F).setStroke()
        let rim = NSBezierPath(ovalIn: window.insetBy(dx: -0.8, dy: -0.8))
        rim.lineWidth = 1.5
        rim.stroke()
    }
}

for points in [16, 32, 128, 256, 512] {
    for density in [1, 2] {
        let side = points * density
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)!
        let transform = NSAffineTransform()
        transform.scale(by: CGFloat(side) / 128)
        transform.concat()
        let tile = NSBezierPath(roundedRect: CGRect(x: 7, y: 7, width: 114, height: 114), xRadius: 26, yRadius: 26)
        NSGradient(colors: [color(0xA73128), color(0xD84F27), color(0xFB8634)])!.draw(in: tile, angle: 126)
        drawRocket(compact: points <= 32)
        NSGraphicsContext.restoreGraphicsState()
        let suffix = density == 1 ? "" : "@2x"
        try rep.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent("icon_\(points)x\(points)\(suffix).png"))
    }
}
