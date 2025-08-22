import os
import pickle
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score

# ---------------------------
# Step 1: Dataset Load
# ---------------------------
# Example dataset - tum apna dataset ka path yahan daal sakti ho
# Columns hone chahiye: ["url", "label"]
# label: 1 = phishing, 0 = safe

data = pd.DataFrame({
    "url": [
        "http://secure-login.com/account",
        "https://paypal.com/login",
        "http://phishing-example.ru/verify",
        "https://google.com",
        "http://fake-bank-update.cn/login",
        "https://github.com",
    ],
    "label": [1, 0, 1, 0, 1, 0]
})

print("📊 Dataset Loaded:")
print(data.head())

# ---------------------------
# Step 2: Features Extraction (TF-IDF)
# ---------------------------
vectorizer = TfidfVectorizer()
X = vectorizer.fit_transform(data["url"])
y = data["label"]

# ---------------------------
# Step 3: Train-Test Split
# ---------------------------
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# ---------------------------
# Step 4: Model Training
# ---------------------------
model = LogisticRegression()
model.fit(X_train, y_train)

# ---------------------------
# Step 5: Evaluate
# ---------------------------
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print(f"✅ Model trained with accuracy: {acc:.2f}")

# ---------------------------
# Step 6: Save Model
# ---------------------------
os.makedirs("models", exist_ok=True)
with open("models/phishing_model.pkl", "wb") as f:
    pickle.dump((model, vectorizer), f)

print("💾 Model saved to models/phishing_model.pkl")
