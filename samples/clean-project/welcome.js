// Safe DOM output counterpart; this file is scanned, not executed.
const params = new URLSearchParams(location.search);
const name = params.get("name");
document.getElementById("welcome").textContent = name;
