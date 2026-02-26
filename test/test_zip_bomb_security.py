"""Tests for zip bomb detection (CVE-2024-10569)"""

import os
import gzip
import tempfile
import pytest
import pandas as pd

from gradio.components import Dataframe
from gradio.security import ZipBombValidator, ZipBombError


class TestZipBombValidator:
    """Test zip bomb detection functionality"""
    
    def test_normal_csv_passes(self, tmp_path):
        """Normal CSV files should pass validation"""
        csv_file = tmp_path / "test.csv"
        df = pd.DataFrame({"a": [1, 2, 3], "b": [4, 5, 6]})
        df.to_csv(csv_file, index=False)
        
        validator = ZipBombValidator()
        # Should not raise
        validator.validate(str(csv_file))
    
    def test_small_compressed_csv_passes(self, tmp_path):
        """Small compressed CSV should pass"""
        csv_file = tmp_path / "test.csv"
        gz_file = tmp_path / "test.csv.gz"
        
        df = pd.DataFrame({"a": range(100), "b": range(100)})
        df.to_csv(csv_file, index=False)
        
        # Compress it
        with open(csv_file, 'rb') as f_in:
            with gzip.open(gz_file, 'wb') as f_out:
                f_out.writelines(f_in)
        
        validator = ZipBombValidator()
        validator.validate(str(gz_file))
    
    def test_oversized_file_rejected(self, tmp_path):
        """Files exceeding size limit should be rejected"""
        large_file = tmp_path / "large.csv"
        
        # Create a file larger than default limit (50MB)
        with open(large_file, 'wb') as f:
            f.write(b'x' * (51 * 1024 * 1024))  # 51MB
        
        validator = ZipBombValidator()
        with pytest.raises(ZipBombError, match="File too large"):
            validator.validate(str(large_file))
    
    def test_zip_bomb_detected(self, tmp_path):
        """Zip bombs should be detected and rejected"""
        csv_file = tmp_path / "bomb.csv"
        gz_file = tmp_path / "bomb.csv.gz"
        
        # Create a highly compressible file (simulated zip bomb)
        # 10MB of zeros compresses to ~10KB
        with open(csv_file, 'wb') as f:
            f.write(b'0,' * 5000000)  # ~10MB of repeated data
        
        with open(csv_file, 'rb') as f_in:
            with gzip.open(gz_file, 'wb') as f_out:
                f_out.writelines(f_in)
        
        # Use strict limits to trigger detection
        validator = ZipBombValidator(
            max_decompressed_mb=5,  # Only allow 5MB decompressed
            max_ratio=10
        )
        
        with pytest.raises(ZipBombError, match="exceeds.*limit|compression ratio"):
            validator.validate(str(gz_file))
    
    def test_dataframe_component_blocks_zip_bomb(self, tmp_path):
        """Dataframe component should block zip bombs"""
        csv_file = tmp_path / "bomb.csv"
        gz_file = tmp_path / "bomb.csv.gz"
        
        # Create zip bomb
        with open(csv_file, 'wb') as f:
            f.write(b'a,b\n' + b'1,2\n' * 1000000)  # Large CSV
        
        with open(csv_file, 'rb') as f_in:
            with gzip.open(gz_file, 'wb', compresslevel=9) as f_out:
                f_out.writelines(f_in)
        
        df_component = Dataframe()
        
        # Should raise ValueError (wrapped ZipBombError)
        with pytest.raises(ValueError, match="validation failed"):
            df_component.postprocess(str(gz_file))
    
    def test_dataframe_component_accepts_normal_csv(self, tmp_path):
        """Dataframe component should accept normal CSV files"""
        csv_file = tmp_path / "normal.csv"
        df = pd.DataFrame({"a": [1, 2, 3], "b": [4, 5, 6]})
        df.to_csv(csv_file, index=False)
        
        df_component = Dataframe()
        result = df_component.postprocess(str(csv_file))
        
        assert result.headers == ["a", "b"]
        assert len(result.data) == 3
    
    def test_dataframe_component_accepts_small_compressed_csv(self, tmp_path):
        """Dataframe component should accept small compressed CSV files"""
        csv_file = tmp_path / "small.csv"
        gz_file = tmp_path / "small.csv.gz"
        
        df = pd.DataFrame({"x": range(50), "y": range(50)})
        df.to_csv(csv_file, index=False)
        
        with open(csv_file, 'rb') as f_in:
            with gzip.open(gz_file, 'wb') as f_out:
                f_out.writelines(f_in)
        
        df_component = Dataframe()
        result = df_component.postprocess(str(gz_file))
        
        assert result.headers == ["x", "y"]
        assert len(result.data) == 50
    
    def test_is_compressed_detection(self):
        """Test compressed file extension detection"""
        assert ZipBombValidator.is_compressed("file.csv.gz") is True
        assert ZipBombValidator.is_compressed("file.csv.bz2") is True
        assert ZipBombValidator.is_compressed("file.csv.zip") is True
        assert ZipBombValidator.is_compressed("file.csv.xz") is True
        assert ZipBombValidator.is_compressed("file.csv") is False
        assert ZipBombValidator.is_compressed("file.txt") is False
