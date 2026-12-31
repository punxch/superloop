// Generate the Finder icon at build time, without opening a window.
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

func draw(_ pixels: Int, to file: URL) {
    let rgb = CGColorSpaceCreateDeviceRGB()
    let g = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
                      bytesPerRow: 0, space: rgb, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    g.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)
    let tile = CGPath(roundedRect: CGRect(x: 60,y: 60,width: 904,height: 904),
                      cornerWidth: 213, cornerHeight: 213,transform: nil)
    g.addPath(tile)
    g.clip()
    let colors = [CGColor(red: 0.07, green: 0.76, blue: 0.65, alpha: 1),
                  CGColor(red: 0.0, green: 0.38, blue: 0.40, alpha: 1)] as CFArray
    let gradient = CGGradient(colorsSpace: rgb, colors: colors, locations: nil)!
    g.drawLinearGradient(gradient,start: CGPoint(x: 160,y: 940),end: CGPoint(x: 820,y: 60),
                         options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    g.setLineCap(.round)
    g.setLineJoin(.round)
    g.setLineWidth(76)
    g.setStrokeColor(CGColor(gray: 1, alpha: 1))
    for _ in 0..<2 {
        g.move(to: CGPoint(x: 234, y: 476))
        g.addCurve(to: CGPoint(x: 696,y: 715), control1: CGPoint(x: 210,y: 745),control2: CGPoint(x: 508,y: 878))
        g.addLine(to: CGPoint(x: 782,y: 622))
        g.move(to: CGPoint(x: 614,y: 620))
        g.addLine(to: CGPoint(x: 782,y: 622))
        g.addLine(to: CGPoint(x: 782,y: 790))
        g.strokePath()
        g.translateBy(x: 1024,y: 1024)
        g.rotate(by: .pi)
    }
    g.setFillColor(CGColor(gray: 1,alpha: 1))
    g.fillEllipse(in: CGRect(x: 447,y: 447,width: 130,height: 130))
    let out = CGImageDestinationCreateWithURL(file as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(out, g.makeImage()!, nil)
    precondition(CGImageDestinationFinalize(out))
}

let dir = URL(fileURLWithPath: CommandLine.arguments[1])
for points in [16,32,128,256,512] {
    for scale in 1...2 {
        let suffix = scale == 2 ? "@2x" : ""
        draw(points * scale,to: dir.appendingPathComponent("icon_\(points)x\(points)\(suffix).png"))
    }
}
