
# 🛡️ FraudShield – Financial Fraud & Transaction Intelligence Platform

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL-4479A1?style=for-the-badge&logo=mysql&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white)
![NumPy](https://img.shields.io/badge/NumPy-013243?style=for-the-badge&logo=numpy&logoColor=white)
![Matplotlib](https://img.shields.io/badge/Matplotlib-11557C?style=for-the-badge)

## 📌 Project Overview

FraudShield is a Financial Fraud & Transaction Intelligence Platform designed to analyze financial transactions, identify suspicious patterns, detect potential fraudulent activities, and generate meaningful insights.

Financial fraud is a major challenge in digital payment systems. Millions of transactions happen every day, making it difficult to manually identify suspicious activities.

FraudShield uses Python, SQL, and data analytics techniques to transform raw financial transaction data into meaningful insights.

## 🎯 Project Objectives

- Analyze large-scale financial transaction datasets.
- Identify fraudulent and legitimate transactions.
- Detect suspicious transaction patterns.
- Analyze transaction amounts and transaction types.
- Identify high-risk transaction activities.
- Perform Exploratory Data Analysis (EDA).
- Generate meaningful visualizations.
- Store and retrieve transaction information using MySQL.
- Export analytical results into CSV and Excel-compatible formats.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming and analysis |
| Pandas | Data cleaning and EDA |
| NumPy | Numerical operations |
| Matplotlib | Data visualization |
| MySQL | Database management |
| SQL | Transaction analysis |
| CSV | Dataset storage |
| Excel | Analytical report exports |

## 📂 Dataset Information

**Dataset:** PaySim – Financial Mobile Money Transactions

**Dataset File:**
`PS_20174392719_1491204439457_log.csv`

The PaySim dataset contains simulated mobile money transactions designed for financial fraud research.

### Important Dataset Columns

| Column | Description |
|---|---|
| step | Transaction time |
| type | Transaction type |
| amount | Transaction amount |
| nameOrig | Sender account |
| nameDest | Receiver account |
| oldbalanceOrg | Sender's previous balance |
| newbalanceOrig | Sender's new balance |
| oldbalanceDest | Receiver's previous balance |
| newbalanceDest | Receiver's new balance |
| isFraud | Fraud indicator |
| isFlaggedFraud | Flagged transaction indicator |

## ⚙️ Data Analytics Workflow

1. Data Collection – Import the raw PaySim dataset.
2. Data Cleaning – Handle missing values, duplicates, and inconsistent records.
3. Exploratory Data Analysis – Analyze transaction patterns and fraud distribution.
4. Numerical Analysis – Perform numerical operations using NumPy.
5. SQL Analysis – Perform filtering, grouping, sorting, and aggregation.
6. Data Visualization – Generate charts using Matplotlib.
7. Reporting – Export processed datasets and analytical results.

## 🐍 Python Implementation

### Pandas
- Data loading and preprocessing.
- Data cleaning.
- Duplicate detection and removal.
- Exploratory Data Analysis.
- Grouping and aggregation.
- Processed CSV generation.

### NumPy
- Numerical calculations.
- Statistical operations.
- Sorting and filtering.
- Array operations.
- Transaction amount analysis.

### Matplotlib
- Fraud distribution visualization.
- Transaction type analysis.
- Transaction amount distribution.
- Analytical charts and figures.

## 🗄️ SQL Concepts Implemented

- SELECT and FROM
- WHERE conditions
- ORDER BY ASC / DESC
- GROUP BY
- Aggregate functions
- COUNT()
- SUM()
- AVG()
- MAX() and MIN()
- CASE statements
- JOIN operations
- Subqueries

## 📊 Data Visualization

The project includes three major analytical visualizations:

**Figure 1 – Fraud Distribution**
- Comparison of fraudulent and legitimate transactions.

**Figure 2 – Transaction Analysis**
- Distribution of different transaction types.

**Figure 3 – Transaction Amount Analysis**
- Analysis of transaction amount patterns.

## 📁 Project Structure

```text
FRAUDSHIELD/
│
├── data/
│   ├── raw/
│   │   └── PS_20174392719_1491204439457_log.csv
│   │
│   └── processed/
│       ├── cleaned_transactions.csv
│       └── fraud_analysis.csv
│
├── pandas_analysis.py
├── numpy_analysis.py
├── matplotlib_analysis.py
│
├── fig1_fraud_distribution.png
├── fig2_transaction_analysis.png
├── fig3_amount_analysis.png
│
├── fraud_shield.sql
├── README.md
└── FraudShield_Report.pdf
```

## 🚀 Key Features

1. Financial transaction analysis.
2. Fraudulent transaction identification using dataset labels.
3. Transaction amount analysis.
4. Transaction type distribution.
5. Data cleaning and preprocessing.
6. SQL-based transaction insights.
7. Statistical and numerical analysis.
8. Visual representation of fraud patterns.
9. Processed dataset generation.
10. Exportable analytical reports.

## 📈 Expected Outcomes

- Better understanding of financial transaction patterns.
- Identification of suspicious transaction characteristics.
- Comparison between fraudulent and legitimate transactions.
- Structured financial transaction database.
- Reusable data analysis scripts.
- Visual reports for analytical decision-making.

## 🔮 Future Enhancements

- Real-time transaction monitoring.
- Interactive fraud analytics dashboard.
- Advanced fraud risk scoring.
- Automated suspicious transaction alerts.
- Machine learning-based fraud prediction.
- Integration with financial transaction APIs.
- Automated Excel report generation.

## ⚠️ Limitations

- Uses a simulated dataset rather than live banking transactions.
- Results depend on dataset quality and characteristics.
- Dataset-based fraud identification does not establish real-world fraud.
- This analytical version does not independently block financial transactions.

## 👨‍💻 Author

**Vignesh K**

B.Tech – Information Technology (Data Analytics)  
Alliance University, Bengaluru, India.

🔗 **GitHub:** https://github.com/VIGNESH19186

🔗 **LinkedIn:** https://linkedin.com/in/vignesh-k-71bb6236a

---

## 📚 References

- PaySim Research Paper
- PaySim GitHub Repository
- Dataset: https://www.kaggle.com/datasets/ealaxi/paysim1

---

⭐ If you find this project interesting, consider giving it a star!
