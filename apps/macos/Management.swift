import AppKit
import SwiftUI
import WebKit

struct EmbeddedHowl: NSViewRepresentable {
    let url: URL
    let allowGitHub: Bool
    let reload: Int
    let failure: (String?) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(url: url, allowGitHub: allowGitHub, failure: failure)
    }

    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = allowGitHub ? .default() : .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        view.uiDelegate = context.coordinator
        view.load(URLRequest(url: url))
        return view
    }

    func updateNSView(_ view: WKWebView, context: Context) {
        if context.coordinator.reload != reload {
            context.coordinator.reload = reload
            view.load(URLRequest(url: url))
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        let url: URL
        let allowGitHub: Bool
        let failure: (String?) -> Void
        var reload = 0

        init(url: URL, allowGitHub: Bool, failure: @escaping (String?) -> Void) {
            self.url = url
            self.allowGitHub = allowGitHub
            self.failure = failure
        }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            guard let target = action.request.url else { return .cancel }
            if allowed(target) { return .allow }
            if action.targetFrame?.isMainFrame == false {
                return target.scheme == "about" || (!allowGitHub && target.scheme == "blob") ? .allow : .cancel
            }
            if action.navigationType == .linkActivated, target.scheme == "https" {
                NSWorkspace.shared.open(target)
            }
            return .cancel
        }

        func webView(
            _ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
            for action: WKNavigationAction, windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if action.targetFrame == nil, let target = action.request.url {
                if allowed(target) { webView.load(action.request) }
                else if action.navigationType == .linkActivated, target.scheme == "https" {
                    NSWorkspace.shared.open(target)
                }
            }
            return nil
        }

        private func allowed(_ target: URL) -> Bool {
            guard target.user == nil, target.password == nil else { return false }
            let sameOrigin = target.scheme == url.scheme && target.host == url.host && target.port == url.port
            let github = allowGitHub && target.scheme == "https" && target.host == "github.com" && target.port == nil
            return sameOrigin || github
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            failure(nil)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            if (error as NSError).code != NSURLErrorCancelled {
                failure("Couldn’t load the dashboard. Check your connection and try again.")
            }
        }
    }
}
