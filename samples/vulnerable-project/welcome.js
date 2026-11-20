// UNSAFE static-analysis fixture; never serve or execute this script.
const params = new URLSearchParams(location.search);
const name = params.get("name");
document.getElementById("welcome").innerHTML = name;
