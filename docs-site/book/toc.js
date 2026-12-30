// Populate the sidebar
//
// This is a script, and not included directly in the page, to control the total size of the book.
// The TOC contains an entry for each page, so if each page includes a copy of the TOC,
// the total size of the page becomes O(n**2).
class MDBookSidebarScrollbox extends HTMLElement {
    constructor() {
        super();
    }
    connectedCallback() {
        this.innerHTML = '<ol class="chapter"><li class="chapter-item expanded "><a href="index.html"><strong aria-hidden="true">1.</strong> Home</a></li><li class="chapter-item expanded "><a href="demo.html"><strong aria-hidden="true">2.</strong> Live demo</a></li><li class="chapter-item expanded "><a href="architecture.html"><strong aria-hidden="true">3.</strong> Architecture Overview</a></li><li class="chapter-item expanded "><a href="silo.html"><strong aria-hidden="true">4.</strong> Silo System</a></li><li class="chapter-item expanded "><a href="memory-model.html"><strong aria-hidden="true">5.</strong> Memory Management</a></li><li class="chapter-item expanded "><a href="research-zero-copy-pages.html"><strong aria-hidden="true">6.</strong> Research: Zero-copy page patterns</a></li><li class="chapter-item expanded "><a href="boot-sequence.html"><strong aria-hidden="true">7.</strong> Boot Sequence</a></li><li class="chapter-item expanded "><a href="ipc-mechanisms.html"><strong aria-hidden="true">8.</strong> IPC Mechanisms</a></li><li class="chapter-item expanded "><a href="architecture-ipc-access-levels.html"><strong aria-hidden="true">9.</strong> IPC Transport Architecture</a></li><li class="chapter-item expanded "><a href="ipc-abi-v2.html"><strong aria-hidden="true">10.</strong> IPC ABI v2 Specification (draft)</a></li><li class="chapter-item expanded "><a href="driver-model.html"><strong aria-hidden="true">11.</strong> Driver Model</a></li><li class="chapter-item expanded "><a href="workqueue.html"><strong aria-hidden="true">12.</strong> Kernel Workqueue</a></li><li class="chapter-item expanded "><a href="abi.html"><strong aria-hidden="true">13.</strong> ABI Overview</a></li><li class="chapter-item expanded "><a href="abi-changelog.html"><strong aria-hidden="true">14.</strong> ABI Changelog</a></li><li class="chapter-item expanded "><a href="abi-matrix.html"><strong aria-hidden="true">15.</strong> ABI Support Matrix</a></li><li class="chapter-item expanded "><a href="linux-abi.html"><strong aria-hidden="true">16.</strong> Linux ABI &amp; OCI Bundles</a></li><li class="chapter-item expanded "><a href="syscalls.html"><strong aria-hidden="true">17.</strong> Syscall Reference</a></li><li class="chapter-item expanded "><a href="syscall.html"><strong aria-hidden="true">18.</strong> Syscall Layer</a></li><li class="chapter-item expanded "><a href="changelog.html"><strong aria-hidden="true">19.</strong> Changelog</a></li><li class="chapter-item expanded "><a href="publishing.html"><strong aria-hidden="true">20.</strong> Publishing</a></li><li class="chapter-item expanded "><a href="kernel-subsystems.html"><strong aria-hidden="true">21.</strong> Kernel Subsystems</a></li><li class="chapter-item expanded "><a href="testing-architecture.html"><strong aria-hidden="true">22.</strong> Testing Architecture</a></li><li class="chapter-item expanded "><a href="testing-findings.html"><strong aria-hidden="true">23.</strong> Testing Findings Report</a></li></ol>';
        // Set the current, active page, and reveal it if it's hidden
        let current_page = document.location.href.toString().split("#")[0];
        if (current_page.endsWith("/")) {
            current_page += "index.html";
        }
        var links = Array.prototype.slice.call(this.querySelectorAll("a"));
        var l = links.length;
        for (var i = 0; i < l; ++i) {
            var link = links[i];
            var href = link.getAttribute("href");
            if (href && !href.startsWith("#") && !/^(?:[a-z+]+:)?\/\//.test(href)) {
                link.href = path_to_root + href;
            }
            // The "index" page is supposed to alias the first chapter in the book.
            if (link.href === current_page || (i === 0 && path_to_root === "" && current_page.endsWith("/index.html"))) {
                link.classList.add("active");
                var parent = link.parentElement;
                if (parent && parent.classList.contains("chapter-item")) {
                    parent.classList.add("expanded");
                }
                while (parent) {
                    if (parent.tagName === "LI" && parent.previousElementSibling) {
                        if (parent.previousElementSibling.classList.contains("chapter-item")) {
                            parent.previousElementSibling.classList.add("expanded");
                        }
                    }
                    parent = parent.parentElement;
                }
            }
        }
        // Track and set sidebar scroll position
        this.addEventListener('click', function(e) {
            if (e.target.tagName === 'A') {
                sessionStorage.setItem('sidebar-scroll', this.scrollTop);
            }
        }, { passive: true });
        var sidebarScrollTop = sessionStorage.getItem('sidebar-scroll');
        sessionStorage.removeItem('sidebar-scroll');
        if (sidebarScrollTop) {
            // preserve sidebar scroll position when navigating via links within sidebar
            this.scrollTop = sidebarScrollTop;
        } else {
            // scroll sidebar to current active section when navigating via "next/previous chapter" buttons
            var activeSection = document.querySelector('#sidebar .active');
            if (activeSection) {
                activeSection.scrollIntoView({ block: 'center' });
            }
        }
        // Toggle buttons
        var sidebarAnchorToggles = document.querySelectorAll('#sidebar a.toggle');
        function toggleSection(ev) {
            ev.currentTarget.parentElement.classList.toggle('expanded');
        }
        Array.from(sidebarAnchorToggles).forEach(function (el) {
            el.addEventListener('click', toggleSection);
        });
    }
}
window.customElements.define("mdbook-sidebar-scrollbox", MDBookSidebarScrollbox);
