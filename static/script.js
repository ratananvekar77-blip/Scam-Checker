const checkBtn = document.getElementById("checkBtn");
const userInput = document.getElementById("userInput");
const resultBox = document.getElementById("result");
const levelText = document.getElementById("levelText");
const scoreFill = document.getElementById("scoreFill");
const scoreText = document.getElementById("scoreText");
const reasonList = document.getElementById("reasonList");
const adviceList = document.getElementById("adviceList");
checkBtn.addEventListener("click", async () => {
  const text = userInput.value.trim();

  if (text === "") {
    alert("Please paste a message or link first.");
    return;
  }

  checkBtn.textContent = "Checking...";
  checkBtn.disabled = true;

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: text })
    });

    const data = await response.json();

    if (!response.ok) {
      alert(data.error || "Something went wrong.");
      return;
    }

    showResult(data);
  } catch (error) {
    alert("Could not connect to the server.");
  } finally {
    checkBtn.textContent = "Check Now";
    checkBtn.disabled = false;
  }
});

function showResult(data) {
  resultBox.classList.remove("hidden");

  levelText.textContent = data.level;
  if (data.score < 30) {
    levelText.style.color = "green";
  } else if (data.score < 60) {
    levelText.style.color = "darkorange";
  } else {
    levelText.style.color = "red";
  }
  scoreText.textContent = "Risk score: " + data.score + " / 100";

  // Bar width and color
  scoreFill.style.width = data.score + "%";
  if (data.score < 30) {
    scoreFill.style.background = "green";
  } else if (data.score < 60) {
    scoreFill.style.background = "orange";
  } else {
    scoreFill.style.background = "red";

  }

  // Reasons list
  reasonList.innerHTML = "";
  data.reasons.forEach(reason => {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonList.appendChild(li);
  });
  
  // Advice list
  adviceList.innerHTML = "";
  data.advice.forEach(tip => {
    const li = document.createElement("li");
    li.textContent = tip;
    adviceList.appendChild(li);
  });
}