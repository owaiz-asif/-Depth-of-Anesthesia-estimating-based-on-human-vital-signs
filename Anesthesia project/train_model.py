import os
import sys
import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import warnings
warnings.filterwarnings('ignore')

from sklearn.ensemble import RandomForestRegressor
from sklearn.model_selection import train_test_split, cross_val_score, KFold
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.metrics import mean_absolute_error, r2_score, mean_squared_error
from sklearn.impute import SimpleImputer

# Optional explainability
try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False

# Directories
os.makedirs("models", exist_ok=True)
os.makedirs("explanation", exist_ok=True)

print("🏥 Anesthesia Dosage Prediction - CSV Mode")
print("=" * 50)

# CSV candidates - look for these files
CSV_CANDIDATES = [
    "medical_dataset_with_anesthesia_dosage.csv",
    "Anesthesia_Simulated_Dataset_v2_with_dosage.csv",
    "anesthesia_dataset.csv",
    "dataset.csv"
]

def load_csv_data():
    """Load data from CSV file"""
    print("🔍 Looking for CSV files...")
    
    for csv_file in CSV_CANDIDATES:
        if os.path.exists(csv_file):
            print(f"✅ Found: {csv_file}")
            try:
                df = pd.read_csv(csv_file)
                if df.empty:
                    print(f"⚠️ {csv_file} is empty, trying next...")
                    continue
                print(f"📊 Loaded {len(df)} rows, {len(df.columns)} columns")
                return df, csv_file
            except Exception as e:
                print(f"❌ Failed to load {csv_file}: {e}")
                continue
    
    # List all CSV files in directory
    csv_files = [f for f in os.listdir('.') if f.endswith('.csv')]
    if csv_files:
        print(f"📁 Found CSV files: {csv_files}")
        print("Please rename one to 'dataset.csv' or update CSV_CANDIDATES")
    else:
        print("❌ No CSV files found in current directory")
    
    return None, None

def clean_column_names(df):
    """Clean and standardize column names"""
    df.columns = df.columns.str.strip().str.lower().str.replace(' ', '_').str.replace('-', '_')
    
    # Common column mappings
    column_mapping = {
        'heartrate': 'heart_rate',
        'systolic_bp': 'bp_systolic', 
        'diastolic_bp': 'bp_diastolic',
        'anesthesia_dosage_(mg/kg)': 'anesthesia_dosage',
        'anesthesia_dosage_mg': 'anesthesia_dosage',
        'bmi': 'body_mass_index',
        'hr': 'heart_rate',
        'sbp': 'bp_systolic',
        'dbp': 'bp_diastolic'
    }
    
    df = df.rename(columns=column_mapping)
    return df

def prepare_data(df):
    """Prepare data for training"""
    print("\n📝 Data preparation...")
    
    # Find target column
    target_candidates = ['anesthesia_dosage', 'dosage', 'anesthesia_dosage_mg', 'dosage_mg/kg']
    target_col = None
    
    for col in target_candidates:
        if col in df.columns:
            target_col = col
            break
    
    if target_col is None:
        print(f"❌ Target column not found. Available columns: {list(df.columns)}")
        return None, None, None, None
    
    print(f"🎯 Target column: {target_col}")
    
    # Define feature columns - matching app.py MODEL_FEATURE_NAMES
    numeric_features = []
    binary_features = []
    
    # Check for numeric features - matching app.py
    possible_numeric = ['age', 'weight', 'bp_systolic', 'bp_diastolic', 'heart_rate', 
                       'spo2', 'temperature', 'eeg']
    
    for col in possible_numeric:
        if col in df.columns:
            numeric_features.append(col)
    
    # Check for binary/categorical features - matching app.py
    possible_binary = ['kidney_disease', 'liver_disease', 'diabetes', 'allergy', 'asthma']
    
    for col in possible_binary:
        if col in df.columns:
            binary_features.append(col)
    
    print(f"📊 Numeric features ({len(numeric_features)}): {numeric_features}")
    print(f"📊 Binary features ({len(binary_features)}): {binary_features}")
    
    if not numeric_features and not binary_features:
        print("❌ No recognizable features found!")
        return None, None, None, None
    
    # Create a copy to avoid SettingWithCopyWarning
    df_clean = df.copy()
    
    # Process numeric features
    numeric_imputer = SimpleImputer(strategy='median')
    for col in numeric_features:
        df_clean[col] = pd.to_numeric(df_clean[col], errors='coerce')
    
    if numeric_features:
        df_clean[numeric_features] = numeric_imputer.fit_transform(df_clean[numeric_features])
    
    # Process binary features (Yes/No -> 1/0)
    for col in binary_features:
        if df_clean[col].dtype == 'object':
            df_clean[col] = df_clean[col].map({'Yes': 1, 'No': 0, 'yes': 1, 'no': 0, 'Y': 1, 'N': 0})
        df_clean[col] = pd.to_numeric(df_clean[col], errors='coerce').fillna(0)
    
    # Handle anesthesia type for encoding
    if 'anesthesia_type' not in df_clean.columns:
        df_clean['anesthesia_type'] = 'General'
    
    df_clean['anesthesia_type'] = df_clean['anesthesia_type'].fillna('General').astype(str)
    
    # Prepare target
    y = pd.to_numeric(df_clean[target_col], errors='coerce')
    valid_idx = ~y.isna()
    
    print(f"✅ Valid samples: {valid_idx.sum()}/{len(df_clean)}")
    
    # Return processed data and feature information
    feature_info = {
        'numeric_features': numeric_features,
        'binary_features': binary_features
    }
    
    return df_clean[valid_idx], feature_info, target_col, y[valid_idx], numeric_imputer

def main():
    # Load data
    data, csv_file = load_csv_data()
    if data is None:
        print("\n❌ No CSV data found. Please ensure you have a CSV file in current directory.")
        sys.exit(1)
    
    # Clean column names
    data = clean_column_names(data)
    
    # Show first few rows and column info
    print(f"\n📋 Dataset Info:")
    print(f"   Shape: {data.shape}")
    print(f"   Columns: {list(data.columns)}")
    
    # Prepare data
    clean_data, feature_info, target_col, y, numeric_imputer = prepare_data(data)
    if clean_data is None:
        sys.exit(1)
    
    # Extract feature lists
    numeric_features = feature_info['numeric_features']
    binary_features = feature_info['binary_features']
    
    # Create feature matrix - matching app.py MODEL_FEATURE_NAMES exactly
    X_numeric = clean_data[numeric_features]
    X_binary = clean_data[binary_features]
    
    # Scale numeric features
    scaler = StandardScaler()
    if numeric_features:
        X_numeric_scaled = scaler.fit_transform(X_numeric)
    else:
        X_numeric_scaled = np.empty((len(clean_data), 0))
    
    # Encode anesthesia type - matching app.py one-hot encoding
    encoder = OneHotEncoder(sparse_output=False, handle_unknown='ignore', drop='first')
    anesthesia_encoded = encoder.fit_transform(clean_data[['anesthesia_type']])
    
    # Create one-hot encoding for anesthesia types to match app.py MODEL_FEATURE_NAMES
    anesthesia_types = ['local', 'regional', 'sedation', 'general']
    anesthesia_cols = ['anesthesia_type_local', 'anesthesia_type_regional', 'anesthesia_type_sedation']
    
    # Create a full anesthesia type matrix with all possible types
    full_anesthesia_matrix = np.zeros((len(clean_data), 3))  # 3 columns for local, regional, sedation
    
    # Fill in the values based on the encoded data
    for i, anesthesia_type in enumerate(clean_data['anesthesia_type'].values):
        if str(anesthesia_type).lower() == 'local':
            full_anesthesia_matrix[i, 0] = 1  # local
        elif str(anesthesia_type).lower() == 'regional':
            full_anesthesia_matrix[i, 1] = 1  # regional
        elif str(anesthesia_type).lower() == 'sedation':
            full_anesthesia_matrix[i, 2] = 1  # sedation
        # 'general' is represented by all zeros (reference category)
    
    # Combine features - matching app.py MODEL_FEATURE_NAMES exactly
    X = np.column_stack([X_numeric_scaled, X_binary.values, full_anesthesia_matrix])
    
    # Create feature names matching app.py MODEL_FEATURE_NAMES exactly
    feature_names = (
        numeric_features + 
        binary_features + 
        anesthesia_cols
    )
    
    print(f"🔢 Final feature matrix: {X.shape}")
    print(f"🔢 Feature names: {feature_names}")
    
    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Train model
    print(f"\n🤖 Training Random Forest...")
    print(f"   Training samples: {len(X_train)}")
    print(f"   Test samples: {len(X_test)}")
        
    model = RandomForestRegressor(
        n_estimators=100,
        max_depth=10,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    train_pred = model.predict(X_train)
    test_pred = model.predict(X_test)
    
    train_r2 = r2_score(y_train, train_pred)
    test_r2 = r2_score(y_test, test_pred)
    train_mae = mean_absolute_error(y_train, train_pred)
    test_mae = mean_absolute_error(y_test, test_pred)
    train_rmse = np.sqrt(mean_squared_error(y_train, train_pred))
    test_rmse = np.sqrt(mean_squared_error(y_test, test_pred))
    
    print(f"\n📈 Results:")
    print(f"   Train R²: {train_r2:.4f}")
    print(f"   Test R²:  {test_r2:.4f}")
    print(f"   Train MAE: {train_mae:.4f}")
    print(f"   Test MAE:  {test_mae:.4f}")
    print(f"   Train RMSE: {train_rmse:.4f}")
    print(f"   Test RMSE:  {test_rmse:.4f}")
    
    # Cross-validation
    cv_scores = cross_val_score(model, X, y, cv=5, scoring='r2')
    print(f"   Cross-validated R²: {cv_scores.mean():.4f} (±{cv_scores.std():.4f})")
    
    # Feature importance
    importance_df = pd.DataFrame({
        'feature': feature_names,
        'importance': model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    print(f"\n🎯 Top 10 Important Features:")
    print(importance_df.head(10).to_string(index=False))
    
    # Save model and preprocessing components
    joblib.dump(model, "models/anesthesia_model.pkl")
    joblib.dump(scaler, "models/numeric_scaler.pkl")
    joblib.dump(numeric_imputer, "models/numeric_imputer.pkl")
    
    # Save feature info
    feature_info_full = {
        'numeric_features': numeric_features,
        'binary_features': binary_features,
        'feature_names': feature_names,
        'target_column': target_col
    }
    joblib.dump(feature_info_full, "models/feature_info.pkl")
    
    print(f"\n💾 Model and preprocessing components saved to models/")
    
    # Save predictions
    clean_data['predicted_dosage'] = model.predict(X)
    clean_data.to_csv("predictions.csv", index=False)
    print(f"📊 Predictions saved to predictions.csv")
    
    # Create feature importance plot
    plt.figure(figsize=(10, 6))
    top_features = importance_df.head(10)
    plt.barh(top_features['feature'], top_features['importance'])
    plt.xlabel('Importance')
    plt.title('Top 10 Feature Importance')
    plt.tight_layout()
    plt.savefig("explanation/feature_importance.png")
    print(f"📈 Feature importance plot saved to explanation/feature_importance.png")
    
    # SHAP explanations if available
    if SHAP_AVAILABLE and len(feature_names) <= 20:  # Limit to avoid too many features
        try:
            explainer = shap.TreeExplainer(model)
            shap_values = explainer.shap_values(X_test)
            
            plt.figure(figsize=(10, 8))
            shap.summary_plot(shap_values, X_test, feature_names=feature_names, show=False)
            plt.savefig("explanation/shap_summary.png")
            print(f"🔍 SHAP summary plot saved to explanation/shap_summary.png")
        except Exception as e:
            print(f"⚠️ Could not generate SHAP plot: {e}")
    
    print(f"\n✅ Training complete!")
    print(f"📋 Summary: {len(clean_data)} samples, {len(feature_names)} features, Test R²={test_r2:.3f}")

if __name__ == "__main__":
    main()