from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
ROOT=Path(__file__).resolve().parents[2]
FEATURES=['bytes','failures','requests','file_count']
def dataset(n=500, seed=42):
    r=np.random.default_rng(seed)
    normal=np.column_stack([r.integers(100,50000,n),r.integers(0,3,n),r.integers(1,50,n),r.integers(0,10,n)])
    abnormal=np.column_stack([r.integers(1000000,9000000,n//5),r.integers(8,40,n//5),r.integers(500,5000,n//5),r.integers(50,200,n//5)])
    df=pd.DataFrame(np.vstack([normal,abnormal]),columns=FEATURES); df['label']=[0]*n+[1]*(n//5); return df

def train():
    df=dataset(); model=IsolationForest(random_state=42,contamination=.1).fit(df.loc[df.label==0,FEATURES].to_numpy()); joblib.dump(model,ROOT/'model.joblib'); df.to_csv(ROOT/'datasets'/'synthetic.csv',index=False); return model

def load():
    return joblib.load(ROOT/'model.joblib') if (ROOT/'model.joblib').exists() else train()

def evaluate():
    model=load(); df=dataset(seed=91); pred=(model.predict(df[FEATURES].to_numpy())==-1).astype(int); return {'synthetic_only':True,'confusion_matrix':confusion_matrix(df.label,pred).tolist(),'metrics':classification_report(df.label,pred,output_dict=True)}
if __name__=='__main__':
    train(); print(evaluate())
