# Live demo

This page streams a **real Strat9 OS guest** running in QEMU with OVMF (UEFI) firmware, rendered in your browser through noVNC. What you see is the actual kernel and bootloader from the build referenced below — no simulator, no screenshot replay.

<div class="demo-build" id="demo-build">
  <p>Build reference unavailable (<code>demo/build.json</code> missing).</p>
</div>

<div class="demo-controls" id="demo-controls" hidden>
  <button id="demo-connect" type="button" disabled>Connect</button>
  <button id="demo-disconnect" type="button" disabled>Disconnect</button>
  <button id="demo-fullscreen" type="button" disabled>Fullscreen</button>
  <button id="demo-ctrlcaltdel" type="button" disabled>Ctrl+Alt+Del</button>
  <label id="demo-password-field" hidden>Password
    <input id="demo-password" type="password" autocomplete="off" disabled>
  </label>
</div>

<div id="demo-screen" class="demo-screen"></div>

<p id="demo-status">Status: not configured.</p>

<div id="demo-offline">
  <p><strong>No live endpoint configured.</strong> The stream is only available when this site is deployed next to a running demo VM.</p>
  <p><a id="demo-download" hidden>Download the image</a></p>
  <p>Or run it locally:</p>
  <pre><code>cargo make iso-uefi-release &amp;&amp; bash tools/scripts/demo-vm.sh</code></pre>
</div>

<link rel="stylesheet" href="./demo/demo.css">
<script type="module" src="./demo/demo.js"></script>
