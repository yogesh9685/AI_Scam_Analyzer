import pandas as pd
import pickle

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

from utils.text_cleaner import clean_text

data = pd.read_csv("dataset/scam_dataset.csv")

data["text"] = data["text"].apply(clean_text)

X = data["text"]
y = data["label"]

vectorizer = TfidfVectorizer(stop_words="english")

X_vec = vectorizer.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(X_vec,y,test_size=0.2)

model = MultinomialNB()

model.fit(X_train,y_train)

pickle.dump(model,open("models/model.pkl","wb"))
pickle.dump(vectorizer,open("models/vectorizer.pkl","wb"))

print("Model trained successfully")