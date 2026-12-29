// The device verification suite in an app (docs/design/verify.md, "Apple app").
// It holds no test logic: it calls `crates/verify` and passes on what it says.
import SwiftUI

@main
struct VerifyApp: App {
    @ObservedObject private var run = Run.shared

    init() {
        #if os(iOS)
        Lifecycle.shared.observe()
        #endif
        // Here rather than in a view, which a driven run need not show.
        if Driver.scenario != nil {
            Run.shared.start()
        }
    }

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading) {
                TextField("Scenario", text: $run.scenario)
                TextField("Settings", text: $run.settings)
                Button("Run") { run.start() }
                ScrollView {
                    Text(run.text)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
            }
            .textFieldStyle(.roundedBorder)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.asciiCapable)
            // A locked screen suspends the app in the middle of a step.
            .onAppear { UIApplication.shared.isIdleTimerDisabled = true }
            #endif
            .disabled(run.running)
            .padding()
        }
    }
}

/// What `scripts/verify-apple` says in the environment, and what it is told on
/// standard output, a line each.
enum Driver {
    static let environment = ProcessInfo.processInfo.environment
    static let scenario = environment["EURIPOS_VERIFY_SCENARIO"]
    static let settings = environment["EURIPOS_VERIFY_SETTINGS"]
    static let attended = environment["EURIPOS_VERIFY_UNATTENDED"] == nil

    static func tell(_ line: String) {
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }
}

#if os(iOS)
/// Passes the app's moves to the background and back on to the suite, as
/// docs/design/api.md, "Calling them from an app", has an app do.
@MainActor
final class Lifecycle: NSObject {
    static let shared = Lifecycle()

    private var task = UIBackgroundTaskIdentifier.invalid

    func observe() {
        let center = NotificationCenter.default
        center.addObserver(
            self, selector: #selector(enterBackground),
            name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(
            self, selector: #selector(enterForeground),
            name: UIApplication.willEnterForegroundNotification, object: nil)
    }

    @objc private func enterBackground() {
        endTask()
        // For the moment the connections take to close: iOS freezes the app
        // soon after this returns.
        task = UIApplication.shared.beginBackgroundTask { Lifecycle.shared.endTask() }
        euripos_verify_lifecycle(false)
        let begun = task
        Task {
            try? await Task.sleep(for: .seconds(1))
            if task == begun { endTask() }
        }
    }

    @objc private func enterForeground() {
        euripos_verify_lifecycle(true)
        endTask()
    }

    private func endTask() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
    }
}
#endif

/// The one run at a time, as the window shows it.
@MainActor
final class Run: ObservableObject {
    static let shared = Run()

    @Published var scenario = Driver.scenario ?? "all"
    @Published var settings = Driver.settings ?? "{}"
    @Published private(set) var text = ""
    @Published private(set) var running = false

    func start() {
        running = true
        text = "Running"
        let (scenario, settings) = (self.scenario, self.settings)
        let thread = Thread {
            Driver.tell("PID: \(ProcessInfo.processInfo.processIdentifier)")
            let report = verify(scenario, withDevice(settings)) { instruction in
                Driver.tell("ACTION: \(instruction)")
                DispatchQueue.main.async { Run.shared.text = instruction }
            }
            do {
                Driver.tell("REPORT: \(try save(report))")
            } catch {
                Driver.tell("ERROR: \(error)")
            }
            if Driver.scenario != nil {
                exit(0)
            }
            DispatchQueue.main.async {
                Run.shared.text = report
                Run.shared.running = false
            }
        }
        // A thread's own default, 512 KiB, is a quarter of a Rust thread's.
        thread.stackSize = 8 << 20
        thread.start()
    }
}

/// Runs the scenario and returns its report; blocks until it ends.
private func verify(
    _ scenario: String, _ settings: String, show: @escaping (String) -> Void
) -> String {
    let announcer = Announcer(show)
    let context = Unmanaged.passUnretained(announcer).toOpaque()
    return withExtendedLifetime(announcer) {
        let report = Driver.attended
            ? euripos_verify_run(scenario, settings, announce, context)
            : euripos_verify_run(scenario, settings, nil, nil)
        defer { euripos_verify_free(report) }
        return report.map { String(cString: $0) } ?? ""
    }
}

/// Carries `show` through the C callback's context.
private final class Announcer {
    let show: (String) -> Void

    init(_ show: @escaping (String) -> Void) {
        self.show = show
    }
}

private func announce(context: UnsafeMutableRawPointer?, instruction: UnsafePointer<CChar>?) {
    guard let context, let instruction else { return }
    Unmanaged<Announcer>.fromOpaque(context).takeUnretainedValue()
        .show(String(cString: instruction))
}

/// `settings` with the system's version and the device's model, which iOS tells
/// only an app, and with the word that `Lifecycle` passes its events on. The suite refuses settings that are no JSON object.
private func withDevice(_ settings: String) -> String {
    #if os(iOS)
    let object = try? JSONSerialization.jsonObject(with: Data(settings.utf8))
    guard var known = object as? [String: Any] else { return settings }
    var system = utsname()
    uname(&system)
    let machine = withUnsafeBytes(of: &system.machine) { bytes in
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
    known["os_version"] = ProcessInfo.processInfo.operatingSystemVersionString
    // A simulator's own machine is the Mac's.
    known["device"] = Driver.environment["SIMULATOR_MODEL_IDENTIFIER"].map { "\($0) simulator" }
        ?? machine
    known["lifecycle_events"] = true
    guard let data = try? JSONSerialization.data(withJSONObject: known) else { return settings }
    return String(decoding: data, as: UTF8.self)
    #else
    return settings
    #endif
}

/// Writes the report and returns its path, the same on both systems below the
/// app's container or the home directory.
private func save(_ report: String) throws -> String {
    let directory = URL.applicationSupportDirectory
        .appending(path: "org.getkono.euripos.verify", directoryHint: .isDirectory)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let file = directory.appending(path: "report.json")
    try Data((report + "\n").utf8).write(to: file, options: .atomic)
    return file.path(percentEncoded: false)
}
