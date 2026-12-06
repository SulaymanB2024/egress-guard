// Optional LOCAL offline pixel-label feature, using the installed macOS Vision
// framework. No network, external model, downloaded SDK asset, or raw recognized
// text in the output. A hit is a feature, not permission to hide or a label.
import AppKit
import Vision
import Foundation

let known: Set<String> = ["ad", "ads", "advertisement", "advertising", "sponsored", "sponsored by", "sponsored content", "paid advertisement", "paid partnership", "paid promotion", "promoted", "promoted content", "advertorial", "anzeige", "werbung", "gesponsert", "publicidad", "anuncio", "patrocinado", "patrocinada", "contenido patrocinado", "publicité", "sponsorisé", "sponsorisée", "contenu sponsorisé", "publicidade", "conteúdo patrocinado", "annons", "annonce", "advertentie", "広告", "赞助", "廣告", "광고"]

func exactDisclosure(_ input: String) -> Bool {
    guard input.count <= 100 else { return false }
    let cleaned = input.precomposedStringWithCompatibilityMapping.unicodeScalars.filter { $0.properties.generalCategory != .format }
    let words = String(String.UnicodeScalarView(cleaned)).lowercased().split(whereSeparator: { $0.isWhitespace })
    let phrase = words.joined(separator: " ").trimmingCharacters(in: CharacterSet(charactersIn: "\"'•·:()[] "))
    return known.contains(phrase) || (words.count >= 2 && words.allSatisfy { $0.count == 1 && $0.first?.isLetter == true } && known.contains(words.joined()))
}

func recognize(handler: VNImageRequestHandler) throws -> (Bool, Double) {
    let r = VNRecognizeTextRequest()
    // Accurate text recognition is acceptable in the external offline lab.
    r.recognitionLevel = .accurate
    r.usesLanguageCorrection = false
    // Supported local languages, no downloads. The installed OS determines coverage.
    let preferred = ["en-US", "de-DE", "es-ES", "fr-FR", "pt-BR"]
    if let supported = try? r.supportedRecognitionLanguages() {
        r.recognitionLanguages = preferred.filter { supported.contains($0) }
    }
    try handler.perform([r])
    var best = 0.0
    for obs in r.results ?? [] {
        if let top = obs.topCandidates(1).first, exactDisclosure(top.string) {
            best = max(best, Double(top.confidence))
        }
    }
    return (best >= 0.80, best)
}

struct Result: Encodable { let file: String; let hit: Bool?; let confidence: Double?; let ms: Double; let status: String }
func now() -> Double { ProcessInfo.processInfo.systemUptime * 1000 }
func encode(_ results: [Result]) throws { FileHandle.standardOutput.write(try JSONEncoder().encode(results)); print("") }

func bitmap(_ label: String) -> CGImage? {
    // Programmatically generated pixel-only controls; no external images or UI.
    let image = NSImage(size: NSSize(width: 280, height: 74), flipped: false) { rect in
        NSColor.white.setFill(); rect.fill()
        let text = NSAttributedString(string: label, attributes: [.font: NSFont.systemFont(ofSize: 25, weight: .semibold), .foregroundColor: NSColor.black])
        text.draw(at: NSPoint(x: 10, y: 20)); return true
    }
    var bounds = NSRect(origin: .zero, size: image.size)
    return image.cgImage(forProposedRect: &bounds, context: nil, hints: nil)
}

if CommandLine.arguments.dropFirst() == ["--self-test"] {
    let cases = [("Sponsored", true), ("Advertisement", true), ("Anzeige", true), ("Campus news", false), ("Sponsored research", false)]
    var results: [Result] = []
    var failed = false
    for (i, c) in cases.enumerated() {
        let start = now()
        guard let image = bitmap(c.0), let result = try? recognize(handler: VNImageRequestHandler(cgImage: image, options: [:])) else { failed = true; continue }
        results.append(Result(file: "control-\(i)", hit: result.0, confidence: result.1, ms: now() - start, status: result.0 == c.1 ? "pass" : "fail"))
        failed = failed || result.0 != c.1
    }
    try encode(results)
    exit(failed ? 1 : 0)
}

// CLI receives only local, bounded screenshot crops from the lab. Never accept
// a URL and never send recognized strings to callers.
let paths = Array(CommandLine.arguments.dropFirst())
guard !paths.isEmpty, paths.count <= 24 else { exit(2) }
var results: [Result] = []
for path in paths {
    let start = now(), url = URL(fileURLWithPath: path)
    let valid = !path.contains("://") && ["png", "jpg", "jpeg"].contains(url.pathExtension.lowercased()) && (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { $0 <= 2_000_000 } == true
    guard valid, let recognized = try? recognize(handler: VNImageRequestHandler(url: url, options: [:])) else {
        results.append(Result(file: url.lastPathComponent, hit: nil, confidence: nil, ms: now() - start, status: "unavailable")); continue
    }
    results.append(Result(file: url.lastPathComponent, hit: recognized.0, confidence: recognized.1, ms: now() - start, status: "ok"))
}
try encode(results)
