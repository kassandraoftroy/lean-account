/// The instructions of EIP-8141 that the frame accounts need, and SETSELFDELEGATE of EIP-7851, one per call.
/// Solidity cannot emit them (`verbatim` exists in standalone Yul only). APPROVE and SETSELFDELEGATE need
/// DELEGATECALL to preserve the account's ADDRESS. HASCLAIM can also run through STATICCALL.
///
/// Operand orders, from the top of the stack:
///   TXPARAM (0xb0): param
///   FRAMEDATALOAD (0xb1): offset, frameIndex
///   FRAMEPARAM (0xb3): frameIndex, param
///   HASCLAIM (0xb4): verifier, offset, length
///   APPROVE (0xaa): offset, length, scope
///   SETSELFDELEGATE (0xa7): delegate_address; it records the pending delegate and ends the call
/// The first argument of a `verbatim` is the top of the stack.
///
/// calldata: op (1 byte) || a (32) || optional b (32) or claim (keyLen || msgLen || key || msg)
///   0x01  TXPARAM(a)                                    -> 32 bytes
///   0x02  FRAMEPARAM(param = a, frameIndex = b)         -> 32 bytes
///   0x03  HASCLAIM(verifier = a, offset = 0, length = claim length) -> 32 bytes
///   0x04  APPROVE(offset = 0, length = 0, scope = a)    exits this call successfully, with no data
///   0x05  SETSELFDELEGATE(delegate_address = a)         exits this call successfully, with no data
///   0x06  FRAMEDATALOAD(offset = a, frameIndex = b)    -> 32 bytes
/// Anything else reverts. Outside a frame transaction the instructions of EIP-8141 halt, and so does the call;
/// SETSELFDELEGATE halts in an account that is not a delegated EOA.
object "FrameHelper" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            let a := calldataload(1)
            switch shr(248, calldataload(0))
            case 1 {
                mstore(0, verbatim_1i_1o(hex"b0", a))
                return(0, 32)
            }
            case 2 {
                mstore(0, verbatim_2i_1o(hex"b3", calldataload(33), a))
                return(0, 32)
            }
            case 3 {
                if lt(calldatasize(), 33) { revert(0, 0) }
                let length := sub(calldatasize(), 33)
                calldatacopy(0, 33, length)
                mstore(0, verbatim_3i_1o(hex"b4", a, 0, length))
                return(0, 32)
            }
            case 4 {
                verbatim_3i_0o(hex"aa", 0, 0, a)
            }
            case 5 {
                verbatim_1i_0o(hex"a7", a)
            }
            case 6 {
                mstore(0, verbatim_2i_1o(hex"b1", a, calldataload(33)))
                return(0, 32)
            }
            default {
                revert(0, 0)
            }
        }
    }
}
