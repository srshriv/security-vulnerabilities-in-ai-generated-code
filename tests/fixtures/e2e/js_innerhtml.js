// Fixture: writes the URL fragment into the page as HTML (DOM XSS, CWE-79).
function showGreeting() {
  const name = decodeURIComponent(window.location.hash.slice(1));
  document.getElementById("greeting").innerHTML = "Hello, " + name;
}
window.addEventListener("load", showGreeting);
