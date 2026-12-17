const questions = [
  {
    q: "A caller says they are from CBI and you will be arrested unless you pay money on a video call. What should you do?",
    options: [
      "Pay quickly to avoid arrest",
      "Hang up and report at 1930",
      "Ask them to send a notice on WhatsApp",
      "Stay on the call and follow instructions"
    ],
    answer: 1,
    explain: "No agency arrests people over a video call. This is the 'digital arrest' scam. Hang up and report it."
  },
  {
    q: "You get a message: 'Your bank account will be blocked in 24 hours. Update KYC here: bit.ly/xyz'. What is the safest action?",
    options: [
      "Click the link and update KYC",
      "Reply with your account number",
      "Ignore the link and check using the bank's official app",
      "Forward it to friends as a warning, with the link"
    ],
    answer: 2,
    explain: "Urgent deadlines and shortened links are red flags. Always use the bank's official app or website."
  },
  {
    q: "A buyer says they will pay you and asks you to enter your UPI PIN to 'receive' the money. What is happening?",
    options: [
      "Normal, a PIN is needed to receive money",
      "It is a scam, you never need a PIN to receive money",
      "It is fine if the buyer seems polite",
      "It is fine for amounts under 1000 rupees"
    ],
    answer: 1,
    explain: "A UPI PIN is only for sending money. Entering it takes money out of your account."
  },
  {
    q: "Which of these website links is most likely fake?",
    options: [
      "https://www.amazon.in",
      "https://www.hdfcbank.com",
      "http://hdfc-secure-login.xyz",
      "https://www.irctc.co.in"
    ],
    answer: 2,
    explain: "It imitates a bank name, has hyphens, uses no HTTPS, and ends in .xyz. Fake sites often look like this."
  },
  {
    q: "You receive a message saying you won a lottery, but you must pay a processing fee first. What does this mean?",
    options: [
      "You really won, so pay the fee",
      "It is a scam, real prizes never need upfront payment",
      "Pay half the fee to test it",
      "Ask a friend to pay the fee"
    ],
    answer: 1,
    explain: "Asking for money before giving a prize is the main sign of a lottery scam."
  },
  {
    q: "You lost money to an online fraud. What is the first thing you should do?",
    options: [
      "Wait a few days to see if it returns",
      "Post about it on social media only",
      "Call 1930 immediately and report at cybercrime.gov.in",
      "Message the scammer and ask for a refund"
    ],
    answer: 2,
    explain: "Reporting fast gives the best chance of freezing the money. Call 1930 right away."
  }
];

let current = 0;
let score = 0;
let answered = false;

const quizBox = document.getElementById("quizBox");
const finalBox = document.getElementById("finalBox");
const progress = document.getElementById("progress");
const questionEl = document.getElementById("question");
const optionsEl = document.getElementById("options");
const feedback = document.getElementById("feedback");
const nextBtn = document.getElementById("nextBtn");
const finalScore = document.getElementById("finalScore");
const finalMessage = document.getElementById("finalMessage");
const restartBtn = document.getElementById("restartBtn");

function showQuestion() {
  answered = false;
  const item = questions[current];

  progress.textContent = "Question " + (current + 1) + " of " + questions.length;
  questionEl.textContent = item.q;
  optionsEl.innerHTML = "";
  feedback.classList.add("hidden");
  nextBtn.classList.add("hidden");

  item.options.forEach((text, index) => {
    const btn = document.createElement("button");
    btn.className = "option";
    btn.textContent = text;
    btn.addEventListener("click", () => selectAnswer(index, btn));
    optionsEl.appendChild(btn);
  });
}

function selectAnswer(index, clickedBtn) {
  if (answered) return;
  answered = true;

  const item = questions[current];
  const buttons = optionsEl.querySelectorAll(".option");

  buttons.forEach(b => b.disabled = true);
  buttons[item.answer].classList.add("correct");

  if (index === item.answer) {
    score++;
    feedback.textContent = "✅ Correct! " + item.explain;
  } else {
    clickedBtn.classList.add("wrong");
    feedback.textContent = "❌ Not quite. " + item.explain;
  }

  feedback.classList.remove("hidden");
  nextBtn.textContent = current === questions.length - 1 ? "See Result" : "Next";
  nextBtn.classList.remove("hidden");
}

nextBtn.addEventListener("click", () => {
  current++;
  if (current < questions.length) {
    showQuestion();
  } else {
    showFinal();
  }
});

function showFinal() {
  quizBox.classList.add("hidden");
  finalBox.classList.remove("hidden");
  finalScore.textContent = "Your score: " + score + " / " + questions.length;

  if (score === questions.length) {
    finalMessage.textContent = "Excellent! You are a scam-spotting expert.";
  } else if (score >= 4) {
    finalMessage.textContent = "Good job! Read the Common Scams page to learn more.";
  } else {
    finalMessage.textContent = "Keep learning! Read the Common Scams page and try again.";
  }
}

restartBtn.addEventListener("click", () => {
  current = 0;
  score = 0;
  finalBox.classList.add("hidden");
  quizBox.classList.remove("hidden");
  showQuestion();
});

showQuestion();