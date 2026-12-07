"""Fuzzy-reconstruction components for QPriv-ZTA E2.

The package keeps the behavioural representation, BCH code construction,
helper-data handling and reconstruction logic separate so that each part can
be unit tested without running the full experiment.
"""

from .quantizer import EnrolmentQuantizer, QuantizerSpec
from .bch_encoder import BCHCode, BCHConfig, DEFAULT_BCH_CONFIGS
from .helper_data import HelperRecord, make_helper_record
from .reconstruction import ReconstructionBatch, reconstruct_batch

__all__ = [
    "EnrolmentQuantizer",
    "QuantizerSpec",
    "BCHCode",
    "BCHConfig",
    "DEFAULT_BCH_CONFIGS",
    "HelperRecord",
    "make_helper_record",
    "ReconstructionBatch",
    "reconstruct_batch",
]
