"""
Neural Network Models for Threat Detection
Autoencoder for anomaly detection + MLP classifier
"""
import torch
import torch.nn as nn
import numpy as np
from typing import Tuple


class ThreatAutoencoder(nn.Module):
    """
    Autoencoder trained on normal traffic.
    High reconstruction error = anomaly = potential threat.
    """
    def __init__(self, input_dim: int = 15, latent_dim: int = 6):
        super().__init__()
        self.input_dim = input_dim
        self.latent_dim = latent_dim

        # Encoder: compress to latent space
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(32, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, latent_dim),
        )

        # Decoder: reconstruct from latent space
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(32, input_dim),
        )

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        z = self.encoder(x)
        reconstructed = self.decoder(z)
        return reconstructed, z

    def reconstruction_error(self, x: torch.Tensor) -> torch.Tensor:
        """Mean squared reconstruction error per sample."""
        reconstructed, _ = self.forward(x)
        return torch.mean((x - reconstructed) ** 2, dim=1)

    def anomaly_score(self, x: torch.Tensor, threshold: float = None) -> np.ndarray:
        """Return normalized anomaly scores (0-1)."""
        self.eval()
        with torch.no_grad():
            errors = self.reconstruction_error(x).numpy()
        if threshold:
            return (errors > threshold).astype(float)
        # Normalize to 0-1 using sigmoid-like scaling
        return 1 / (1 + np.exp(-5 * (errors - errors.mean()) / (errors.std() + 1e-8)))


class ThreatMLP(nn.Module):
    """
    Multi-layer perceptron for binary threat classification.
    """
    def __init__(self, input_dim: int = 15, hidden_dims: list = None, n_classes: int = 2):
        super().__init__()
        if hidden_dims is None:
            hidden_dims = [64, 32, 16]

        layers = []
        in_dim = input_dim
        for h in hidden_dims:
            layers.extend([
                nn.Linear(in_dim, h),
                nn.BatchNorm1d(h),
                nn.GELU(),
                nn.Dropout(0.2),
            ])
            in_dim = h
        layers.append(nn.Linear(in_dim, n_classes))
        self.network = nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.network(x)

    def predict_proba(self, x: torch.Tensor) -> np.ndarray:
        self.eval()
        with torch.no_grad():
            logits = self.forward(x)
            return torch.softmax(logits, dim=1).numpy()


def train_autoencoder(
    X_normal: np.ndarray,
    epochs: int = 50,
    lr: float = 1e-3,
    batch_size: int = 256,
) -> Tuple[ThreatAutoencoder, float]:
    """
    Train autoencoder on normal traffic only.
    Returns (model, reconstruction_threshold).
    """
    import torch.optim as optim
    from torch.utils.data import DataLoader, TensorDataset

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    X_tensor = torch.FloatTensor(X_normal).to(device)
    dataset = TensorDataset(X_tensor)
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True, drop_last=True)

    model = ThreatAutoencoder(input_dim=X_normal.shape[1]).to(device)
    optimizer = optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)
    criterion = nn.MSELoss()

    model.train()
    for epoch in range(epochs):
        total_loss = 0.0
        for (batch,) in loader:
            optimizer.zero_grad()
            reconstructed, _ = model(batch)
            loss = criterion(reconstructed, batch)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += loss.item()
        scheduler.step()

        if (epoch + 1) % 10 == 0:
            avg_loss = total_loss / len(loader)
            print(f"  Autoencoder Epoch {epoch+1}/{epochs} - Loss: {avg_loss:.6f}")

    # Compute threshold: 95th percentile of reconstruction errors on normal data
    model.eval()
    with torch.no_grad():
        errors = model.reconstruction_error(X_tensor).cpu().numpy()
    threshold = float(np.percentile(errors, 95))

    return model.cpu(), threshold


def train_mlp_classifier(
    X_train: np.ndarray,
    y_train: np.ndarray,
    epochs: int = 50,
    lr: float = 1e-3,
    batch_size: int = 256,
) -> ThreatMLP:
    """Train MLP binary classifier."""
    import torch.optim as optim
    from torch.utils.data import DataLoader, TensorDataset

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    X_t = torch.FloatTensor(X_train).to(device)
    y_t = torch.LongTensor(y_train).to(device)
    dataset = TensorDataset(X_t, y_t)
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True, drop_last=True)

    model = ThreatMLP(input_dim=X_train.shape[1]).to(device)
    optimizer = optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = optim.lr_scheduler.OneCycleLR(optimizer, max_lr=lr, epochs=epochs, steps_per_epoch=len(loader))
    criterion = nn.CrossEntropyLoss()

    model.train()
    for epoch in range(epochs):
        total_loss = 0.0
        for X_batch, y_batch in loader:
            optimizer.zero_grad()
            logits = model(X_batch)
            loss = criterion(logits, y_batch)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            total_loss += loss.item()

        if (epoch + 1) % 10 == 0:
            print(f"  MLP Epoch {epoch+1}/{epochs} - Loss: {total_loss/len(loader):.4f}")

    return model.cpu()
